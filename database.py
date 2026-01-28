"""
Database initialization and utilities.
"""

import os
from flask import Flask
from models import db, init_db, Discussion, SecurityIssue, ScanLog
from datetime import datetime, timedelta


def create_app(config=None):
    """Create and configure Flask application."""
    app = Flask(__name__)
    
    # Database configuration
    db_path = os.path.join(os.path.dirname(__file__), 'security_intel.db')
    app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_path}'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
        'pool_pre_ping': True,
        'pool_recycle': 300
    }
    
    if config:
        app.config.update(config)
    
    init_db(app)
    return app


def seed_database(app):
    """Seed database with initial security issues."""
    with app.app_context():
        # Check if already seeded
        if SecurityIssue.query.first():
            print("Database already seeded.")
            return
        
        # Define known security issues with mitigations
        issues = [
            {
                'issue_type': 'Credential/API Key Exposure',
                'description': 'API keys, tokens, or credentials exposed in environment or code',
                'mitigation': 'Use environment variables, rotate keys regularly, implement key rotation policies',
                'severity': 'critical'
            },
            {
                'issue_type': 'Authentication Bypass',
                'description': 'Missing or weak authentication allowing unauthorized access',
                'mitigation': 'Configure reverse proxy authentication, enable rate limiting, use HTTPS',
                'severity': 'critical'
            },
            {
                'issue_type': 'Remote Code Execution (RCE)',
                'description': 'Vulnerability allowing attackers to execute arbitrary code',
                'mitigation': 'Run container with non-root user, use seccomp/AppArmor, sandbox execution',
                'severity': 'critical'
            },
            {
                'issue_type': 'Exposed Gateway/Control Panel',
                'description': 'Admin interfaces or gateways exposed to public internet',
                'mitigation': 'Use firewall rules, reverse proxy with authentication, or put behind VPN',
                'severity': 'critical'
            },
            {
                'issue_type': 'Signal Pairing Credentials Exposed',
                'description': 'Pairing credentials or tokens visible in temp files or logs',
                'mitigation': 'Ensure temp files have restricted permissions (600/700), use private directories',
                'severity': 'high'
            },
            {
                'issue_type': 'No Privilege Separation',
                'description': 'Running with excessive privileges (e.g., as root)',
                'mitigation': 'Run with minimal privileges, use containerization, implement network isolation',
                'severity': 'high'
            },
            {
                'issue_type': 'Prompt Injection Risk',
                'description': 'LLM vulnerable to malicious prompt injection attacks',
                'mitigation': 'Input validation, sandbox prompts, monitor for injection patterns',
                'severity': 'medium'
            },
            {
                'issue_type': 'Data Leakage',
                'description': 'Sensitive data exposed through responses or logs',
                'mitigation': 'Implement data sanitization, limit response exposure, secure logging',
                'severity': 'high'
            },
            {
                'issue_type': 'Unauthenticated API Access',
                'description': 'APIs accessible without authentication',
                'mitigation': 'Implement API authentication, use API keys or OAuth',
                'severity': 'high'
            },
            {
                'issue_type': 'Insecure File Upload',
                'description': 'File upload functionality without proper validation',
                'mitigation': 'Validate file types, scan uploads, store outside web root',
                'severity': 'medium'
            }
        ]
        
        for issue_data in issues:
            issue = SecurityIssue(**issue_data)
            db.session.add(issue)
        
        db.session.commit()
        print(f"Seeded {len(issues)} security issues.")


def get_statistics():
    """Get dashboard statistics."""
    now = datetime.utcnow()
    day_ago = now - timedelta(days=1)
    week_ago = now - timedelta(days=7)
    
    stats = {
        'total_discussions': Discussion.query.count(),
        'last_24h': Discussion.query.filter(Discussion.published_date >= day_ago).count(),
        'last_week': Discussion.query.filter(Discussion.published_date >= week_ago).count(),
        'by_severity': {},
        'by_source': {},
        'avg_severity': 0,
        'top_issues': [],
        'recent_discussions': [],
        'last_scan': None
    }
    
    # Severity distribution
    for severity in ['critical', 'high', 'medium', 'low']:
        stats['by_severity'][severity] = Discussion.query.filter_by(severity=severity).count()
    
    # Source distribution
    for source, _ in Discussion.query.with_entities(Discussion.source).distinct().all():
        stats['by_source'][source] = Discussion.query.filter_by(source=source).count()
    
    # Average severity
    avg = db.session.query(db.func.avg(Discussion.severity_score)).scalar()
    stats['avg_severity'] = round(avg, 1) if avg else 0
    
    # Top issues by mention count
    issues = SecurityIssue.query.order_by(SecurityIssue.mention_count.desc()).limit(10).all()
    stats['top_issues'] = [i.to_dict() for i in issues]
    
    # Recent discussions
    recent = Discussion.query.order_by(Discussion.published_date.desc()).limit(10).all()
    stats['recent_discussions'] = [d.to_dict() for d in recent]
    
    # Last scan
    last_scan = ScanLog.query.filter_by(status='completed').order_by(ScanLog.completed_at.desc()).first()
    stats['last_scan'] = last_scan.to_dict() if last_scan else None
    
    return stats


if __name__ == '__main__':
    # Initialize and seed database
    app = create_app()
    seed_database(app)
    print("Database initialized and seeded.")
