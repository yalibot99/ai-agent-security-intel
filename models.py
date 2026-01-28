"""
Database models for AI Agent Security Intelligence Platform.
Uses SQLAlchemy with SQLite for persistence.
"""

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Discussion(db.Model):
    """Represents a security discussion from any source."""
    
    id = db.Column(db.Integer, primary_key=True)
    source = db.Column(db.String(50), nullable=False, index=True)
    title = db.Column(db.String(500), nullable=False)
    url = db.Column(db.String(1000), nullable=False, unique=True)
    author = db.Column(db.String(100))
    content_snippet = db.Column(db.Text)
    severity = db.Column(db.String(20), nullable=False, index=True)
    severity_score = db.Column(db.Integer, nullable=False)
    published_date = db.Column(db.DateTime, nullable=False, index=True)
    fetched_date = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    engagement = db.Column(db.Integer, default=0)
    
    # Relationships
    issues = db.relationship('SecurityIssue', secondary='discussion_issues', backref='discussions')
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization."""
        return {
            'id': self.id,
            'source': self.source,
            'title': self.title,
            'url': self.url,
            'author': self.author,
            'content_snippet': self.content_snippet[:200] if self.content_snippet else None,
            'severity': self.severity,
            'severity_score': self.severity_score,
            'published_date': self.published_date.isoformat(),
            'fetched_date': self.fetched_date.isoformat(),
            'engagement': self.engagement,
            'issues': [i.to_dict() for i in self.issues]
        }
    
    def __repr__(self):
        return f'<Discussion {self.id}: {self.title[:50]}>'


class SecurityIssue(db.Model):
    """Represents a security issue type with mitigation advice."""
    
    id = db.Column(db.Integer, primary_key=True)
    issue_type = db.Column(db.String(100), nullable=False, unique=True, index=True)
    description = db.Column(db.Text)
    mitigation = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True)
    mention_count = db.Column(db.Integer, default=0)
    last_mentioned = db.Column(db.DateTime)
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization."""
        return {
            'id': self.id,
            'issue_type': self.issue_type,
            'description': self.description,
            'mitigation': self.mitigation,
            'severity': self.severity,
            'mention_count': self.mention_count,
            'last_mentioned': self.last_mentioned.isoformat() if self.last_mentioned else None
        }
    
    def __repr__(self):
        return f'<SecurityIssue {self.issue_type}>'


# Association table for many-to-many relationship
discussion_issues = db.Table(
    'discussion_issues',
    db.Column('discussion_id', db.Integer, db.ForeignKey('discussion.id'), primary_key=True),
    db.Column('issue_id', db.Integer, db.ForeignKey('security_issue.id'), primary_key=True)
)


class ScanLog(db.Model):
    """Tracks scan runs for monitoring and debugging."""
    
    id = db.Column(db.Integer, primary_key=True)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime)
    status = db.Column(db.String(20), nullable=False)  # running, completed, failed
    discussions_found = db.Column(db.Integer, default=0)
    sources_searched = db.Column(db.Integer, default=0)
    error_message = db.Column(db.Text)
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization."""
        return {
            'id': self.id,
            'started_at': self.started_at.isoformat(),
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'status': self.status,
            'discussions_found': self.discussions_found,
            'sources_searched': self.sources_searched,
            'error_message': self.error_message
        }
    
    def __repr__(self):
        return f'<ScanLog {self.id}: {self.status}>'


def init_db(app):
    """Initialize database with Flask app."""
    db.init_app(app)
    with app.app_context():
        db.create_all()


def get_or_create_issue(issue_type, mitigation, severity, description=None):
    """Get existing issue or create new one."""
    issue = SecurityIssue.query.filter_by(issue_type=issue_type).first()
    if not issue:
        issue = SecurityIssue(
            issue_type=issue_type,
            mitigation=mitigation,
            severity=severity,
            description=description
        )
        db.session.add(issue)
        db.session.commit()
    return issue


def update_issue_mentions(issue_type):
    """Update mention count for an issue."""
    issue = SecurityIssue.query.filter_by(issue_type=issue_type).first()
    if issue:
        issue.mention_count = Discussion.query.join(discussion_issues).join(
            SecurityIssue
        ).filter(SecurityIssue.issue_type == issue_type).count()
        issue.last_mentioned = datetime.utcnow()
        db.session.commit()
