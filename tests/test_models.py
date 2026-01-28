"""
Tests for database models.
"""

import pytest
from datetime import datetime, timedelta
from flask import Flask

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db, Discussion, SecurityIssue, ScanLog, discussion_issues


@pytest.fixture
def app():
    """Create test Flask application."""
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['TESTING'] = True
    
    db.init_app(app)
    with app.app_context():
        db.create_all()
        yield app
        db.drop_all()


@pytest.fixture
def sample_discussion(app):
    """Create a sample discussion for testing."""
    with app.app_context():
        discussion = Discussion(
            source='Hacker News',
            title='Test Security Vulnerability in AI Agent',
            url='https://example.com/test1',
            author='testuser',
            content_snippet='This is a test discussion about security...',
            severity='critical',
            severity_score=100,
            published_date=datetime.utcnow(),
            fetched_date=datetime.utcnow(),
            engagement=42
        )
        db.session.add(discussion)
        db.session.commit()
        
        return discussion.id


@pytest.fixture
def sample_issue(app):
    """Create a sample security issue for testing."""
    with app.app_context():
        issue = SecurityIssue(
            issue_type='Test Issue',
            description='A test security issue',
            mitigation='Test mitigation steps',
            severity='high',
            mention_count=5,
            last_mentioned=datetime.utcnow()
        )
        db.session.add(issue)
        db.session.commit()
        
        return issue.id


class TestDiscussionModel:
    """Tests for Discussion model."""
    
    def test_create_discussion(self, app):
        """Test creating a discussion."""
        with app.app_context():
            discussion = Discussion(
                source='Reddit',
                title='Test Post',
                url='https://reddit.com/test/123',
                severity='high',
                severity_score=75,
                published_date=datetime.utcnow()
            )
            db.session.add(discussion)
            db.session.commit()
            
            assert discussion.id is not None
            assert discussion.source == 'Reddit'
            assert discussion.title == 'Test Post'
            assert discussion.severity == 'high'
    
    def test_discussion_to_dict(self, app, sample_discussion):
        """Test discussion serialization to dictionary."""
        with app.app_context():
            discussion = Discussion.query.get(sample_discussion)
            data = discussion.to_dict()
            
            assert 'id' in data
            assert 'source' in data
            assert 'title' in data
            assert 'url' in data
            assert 'severity' in data
            assert 'severity_score' in data
            assert 'issues' in data
            assert isinstance(data['issues'], list)
    
    def test_discussion_query_by_severity(self, app):
        """Test querying discussions by severity."""
        with app.app_context():
            # Create discussions with different severities
            for severity in ['critical', 'high', 'medium', 'low']:
                discussion = Discussion(
                    source='Test',
                    title=f'Test {severity}',
                    url=f'https://example.com/{severity}',
                    severity=severity,
                    severity_score=50,
                    published_date=datetime.utcnow()
                )
                db.session.add(discussion)
            db.session.commit()
            
            critical_count = Discussion.query.filter_by(severity='critical').count()
            assert critical_count == 1
    
    def test_discussion_query_by_source(self, app):
        """Test querying discussions by source."""
        with app.app_context():
            discussion = Discussion(
                source='Hacker News',
                title='HN Post',
                url='https://example.com/hn',
                severity='medium',
                severity_score=50,
                published_date=datetime.utcnow()
            )
            db.session.add(discussion)
            db.session.commit()
            
            hn_count = Discussion.query.filter_by(source='Hacker News').count()
            assert hn_count == 1
    
    def test_discussion_unique_url(self, app):
        """Test that discussions must have unique URLs."""
        with app.app_context():
            discussion1 = Discussion(
                source='Test',
                title='First',
                url='https://example.com/unique',
                severity='low',
                severity_score=25,
                published_date=datetime.utcnow()
            )
            db.session.add(discussion1)
            db.session.commit()
            
            discussion2 = Discussion(
                source='Test',
                title='Second',
                url='https://example.com/unique',  # Same URL
                severity='low',
                severity_score=25,
                published_date=datetime.utcnow()
            )
            db.session.add(discussion2)
            
            with pytest.raises(Exception):  # IntegrityError
                db.session.commit()


class TestSecurityIssueModel:
    """Tests for SecurityIssue model."""
    
    def test_create_issue(self, app):
        """Test creating a security issue."""
        with app.app_context():
            issue = SecurityIssue(
                issue_type='Credential Exposure',
                description='Credentials are exposed',
                mitigation='Use environment variables',
                severity='critical'
            )
            db.session.add(issue)
            db.session.commit()
            
            assert issue.id is not None
            assert issue.issue_type == 'Credential Exposure'
            assert issue.severity == 'critical'
            assert issue.mention_count == 0
    
    def test_issue_to_dict(self, app, sample_issue):
        """Test issue serialization to dictionary."""
        with app.app_context():
            issue = SecurityIssue.query.get(sample_issue)
            data = issue.to_dict()
            
            assert 'id' in data
            assert 'issue_type' in data
            assert 'mitigation' in data
            assert 'severity' in data
            assert 'mention_count' in data
    
    def test_issue_unique_type(self, app):
        """Test that issue types must be unique."""
        with app.app_context():
            issue1 = SecurityIssue(
                issue_type='RCE',
                mitigation='Fix it',
                severity='critical'
            )
            db.session.add(issue1)
            db.session.commit()
            
            issue2 = SecurityIssue(
                issue_type='RCE',  # Same type
                mitigation='Another fix',
                severity='high'
            )
            db.session.add(issue2)
            
            with pytest.raises(Exception):  # IntegrityError
                db.session.commit()


class TestScanLogModel:
    """Tests for ScanLog model."""
    
    def test_create_scan_log(self, app):
        """Test creating a scan log entry."""
        with app.app_context():
            scan_log = ScanLog(
                started_at=datetime.utcnow(),
                status='running',
                discussions_found=0,
                sources_searched=5
            )
            db.session.add(scan_log)
            db.session.commit()
            
            assert scan_log.id is not None
            assert scan_log.status == 'running'
            assert scan_log.discussions_found == 0
    
    def test_scan_log_to_dict(self, app):
        """Test scan log serialization."""
        with app.app_context():
            scan_log = ScanLog(
                started_at=datetime.utcnow(),
                status='completed',
                completed_at=datetime.utcnow(),
                discussions_found=10,
                sources_searched=5
            )
            db.session.add(scan_log)
            db.session.commit()
            
            data = scan_log.to_dict()
            assert 'id' in data
            assert 'status' in data
            assert 'discussions_found' in data
            assert 'sources_searched' in data


class TestRelationships:
    """Tests for model relationships."""
    
    def test_discussion_issues_relationship(self, app):
        """Test many-to-many relationship between discussions and issues."""
        with app.app_context():
            # Create issue
            issue = SecurityIssue(
                issue_type='Test Issue',
                mitigation='Test',
                severity='high'
            )
            db.session.add(issue)
            db.session.commit()
            
            # Create discussion with issue
            discussion = Discussion(
                source='Test',
                title='Test Discussion',
                url='https://example.com/disc',
                severity='high',
                severity_score=75,
                published_date=datetime.utcnow()
            )
            discussion.issues.append(issue)
            db.session.add(discussion)
            db.session.commit()
            
            # Verify relationship
            loaded_discussion = Discussion.query.filter_by(url='https://example.com/disc').first()
            assert len(loaded_discussion.issues) == 1
            assert loaded_discussion.issues[0].issue_type == 'Test Issue'


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
