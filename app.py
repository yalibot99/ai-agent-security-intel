#!/usr/bin/env python3
"""
Flask Dashboard for AI Agent Security Intelligence Platform.
Serves the dashboard and API endpoints.
"""

import os
import json
from datetime import datetime, timedelta
from flask import Flask, render_template, jsonify, request

from models import db, Discussion, SecurityIssue, ScanLog
from database import create_app, seed_database, get_statistics
from security_intel import run_intelligence_gathering


# Create Flask app
app = create_app()

# Ensure database is seeded
seed_database(app)


@app.route('/')
def index():
    """Main dashboard page."""
    return render_template('dashboard.html')


@app.route('/api/discussions')
def api_discussions():
    """Return all discussions with optional filtering."""
    # Query parameters
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    severity = request.args.get('severity')
    source = request.args.get('source')
    days = request.args.get('days', 7, type=int)
    
    # Build query
    query = Discussion.query
    
    if severity:
        query = query.filter_by(severity=severity)
    if source:
        query = query.filter_by(source=source)
    
    cutoff = datetime.utcnow() - timedelta(days=days)
    query = query.filter(Discussion.published_date >= cutoff)
    
    # Order and paginate
    discussions = query.order_by(Discussion.published_date.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    return jsonify({
        'discussions': [d.to_dict() for d in discussions.items],
        'total': discussions.total,
        'page': discussions.page,
        'per_page': per_page,
        'pages': discussions.pages
    })


@app.route('/api/discussions/<int:discussion_id>')
def api_discussion_detail(discussion_id):
    """Return single discussion by ID."""
    discussion = Discussion.query.get_or_404(discussion_id)
    return jsonify(discussion.to_dict())


@app.route('/api/issues')
def api_issues():
    """Return security issues sorted by mention count."""
    sort = request.args.get('sort', 'count')  # count, severity, recent
    limit = request.args.get('limit', 10, type=int)
    
    if sort == 'severity':
        issues = SecurityIssue.query.order_by(
            db.func.cast(SecurityIssue.severity, db.Integer).desc()
        ).limit(limit).all()
    elif sort == 'recent':
        issues = SecurityIssue.query.filter(
            SecurityIssue.last_mentioned != None
        ).order_by(SecurityIssue.last_mentioned.desc()).limit(limit).all()
    else:  # sort by count
        issues = SecurityIssue.query.order_by(
            SecurityIssue.mention_count.desc()
        ).limit(limit).all()
    
    return jsonify({
        'issues': [i.to_dict() for i in issues]
    })


@app.route('/api/summary')
def api_summary():
    """Return dashboard summary statistics."""
    stats = get_statistics()
    return jsonify(stats)


@app.route('/api/refresh', methods=['POST'])
def api_refresh():
    """Trigger new intelligence gathering run."""
    try:
        saved_count = run_intelligence_gathering(app)
        return jsonify({
            'status': 'success',
            'message': f'Intelligence gathering complete. Saved {saved_count} new discussions.',
            'discussions_found': saved_count
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


@app.route('/api/health')
def api_health():
    """Health check endpoint."""
    try:
        # Check database connection
        db.session.execute(db.text('SELECT 1'))
        
        # Get basic stats
        total_discussions = Discussion.query.count()
        last_scan = ScanLog.query.filter_by(status='completed').order_by(
            ScanLog.completed_at.desc()
        ).first()
        
        return jsonify({
            'status': 'healthy',
            'database': 'connected',
            'total_discussions': total_discussions,
            'last_scan': last_scan.completed_at.isoformat() if last_scan else None
        })
    except Exception as e:
        return jsonify({
            'status': 'unhealthy',
            'error': str(e)
        }), 500


@app.route('/api/scan-history')
def api_scan_history():
    """Return recent scan history."""
    scans = ScanLog.query.order_by(ScanLog.started_at.desc()).limit(20).all()
    return jsonify({
        'scans': [s.to_dict() for s in scans]
    })


@app.route('/api/export')
def api_export():
    """Export all data as JSON."""
    discussions = Discussion.query.order_by(Discussion.published_date.desc()).all()
    issues = SecurityIssue.query.all()
    
    export_data = {
        'export_date': datetime.utcnow().isoformat(),
        'discussions': [d.to_dict() for d in discussions],
        'issues': [i.to_dict() for i in issues]
    }
    
    return jsonify(export_data)


@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Not found'}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({'error': 'Server error'}), 500


if __name__ == '__main__':
    print("\n🚀 AI Agent Security Intelligence Dashboard")
    print("📊 Running at http://localhost:5000\n")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
