"""
Tests for security intelligence gathering module.
"""

import pytest
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security_intel import rate_severity, SEVERITY_KEYWORDS


class TestSeverityScoring:
    """Tests for severity scoring function."""
    
    def test_critical_severity(self):
        """Test detection of critical severity keywords."""
        text = "This vulnerability allows remote code execution as root with unauthenticated access. Critical flaw!"
        severity, score = rate_severity(text)
        assert severity == 'critical'
        assert score == 100
    
    def test_high_severity(self):
        """Test detection of high severity keywords."""
        text = "The system is exposed and vulnerable to exploit. API keys are at risk."
        severity, score = rate_severity(text)
        assert severity == 'high'
        assert score == 75
    
    def test_medium_severity(self):
        """Test detection of medium severity keywords."""
        text = "There is a potential concern. We recommend best practices for security."
        severity, score = rate_severity(text)
        assert severity == 'medium'
        assert score == 50
    
    def test_low_severity(self):
        """Test detection of low severity keywords."""
        text = "Here are some tips for setup and configuration. A guide for getting started."
        severity, score = rate_severity(text)
        assert severity == 'low'
        assert score == 25
    
    def test_no_keywords(self):
        """Test handling of text with no severity keywords."""
        text = "This is a normal conversation about weather."
        severity, score = rate_severity(text)
        assert severity == 'low'
        assert score == 25
    
    def test_case_insensitive(self):
        """Test that keyword matching is case insensitive."""
        text = "RCE vulnerability detected (uppercase)"
        severity, score = rate_severity(text)
        assert severity == 'critical'
        assert score == 100
    
    def test_credential_theft(self):
        """Test credential theft related keywords."""
        text = "Credential theft and private key exposure detected"
        severity, score = rate_severity(text)
        assert severity == 'critical'
        assert score == 100
    
    def test_prompt_injection(self):
        """Test prompt injection detection."""
        text = "The LLM is vulnerable to prompt injection attacks"
        severity, score = rate_severity(text)
        assert severity == 'high'
        assert score == 75
    
    def test_data_leak(self):
        """Test data leak related keywords."""
        text = "Chat logs and data leak from the system"
        severity, score = rate_severity(text)
        assert severity == 'high'
        assert score == 75
    
    def test_empty_text(self):
        """Test handling of empty text."""
        text = ""
        severity, score = rate_severity(text)
        assert severity == 'low'
        assert score == 25


class TestSeverityKeywords:
    """Tests for severity keyword definitions."""
    
    def test_all_severity_levels_defined(self):
        """Verify all severity levels are defined."""
        assert 'critical' in SEVERITY_KEYWORDS
        assert 'high' in SEVERITY_KEYWORDS
        assert 'medium' in SEVERITY_KEYWORDS
        assert 'low' in SEVERITY_KEYWORDS
    
    def test_critical_keywords_have_rce(self):
        """Verify critical keywords include RCE."""
        assert 'rce' in SEVERITY_KEYWORDS['critical']
        assert 'remote code execution' in SEVERITY_KEYWORDS['critical']
    
    def test_high_keywords_have_exposed(self):
        """Verify high keywords include exposed and vulnerability."""
        assert 'exposed' in SEVERITY_KEYWORDS['high']
        assert 'vulnerability' in SEVERITY_KEYWORDS['high']


class TestIntelligenceFunctions:
    """Tests for intelligence gathering functions."""
    
    def test_hours_back_is_24(self):
        """Test HOURS_BACK is 24."""
        import security_intel
        assert security_intel.HOURS_BACK == 24
    
    def test_user_agent_contains_project_name(self):
        """Test USER_AGENT contains project name."""
        import security_intel
        assert 'SecurityIntelBot' in security_intel.USER_AGENT
    
    def test_all_functions_exist(self):
        """Test all major functions exist."""
        from security_intel import (
            rate_severity, extract_issues, search_hacker_news,
            search_reddit, search_security_blogs, search_github_advisories,
            search_x_twitter, save_discussions, run_intelligence_gathering
        )
        for func in [rate_severity, extract_issues, search_hacker_news,
                     search_reddit, search_security_blogs, search_github_advisories,
                     search_x_twitter, save_discussions, run_intelligence_gathering]:
            assert callable(func)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
