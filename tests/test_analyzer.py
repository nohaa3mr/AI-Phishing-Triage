
import pytest

from core.analyzer import PhishingAnalyzer


def test_complete_phishing_analysis():
    raw_email = """\
From: Security <security@example.com>
To: user@example.com
Reply-To: attacker@malicious.com
Subject: Urgent Account Verification
Message-ID: <test123@example.com>
Authentication-Results: mx.example.com; spf=fail; dkim=pass; dmarc=fail
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Your account has been suspended.
Verify your account here: http://192.168.1.10/login
"""

    result = PhishingAnalyzer.analyze(raw_email)

    assert result["email"]["subject"] == "Urgent Account Verification"

    assert result["headers"]["sender_mismatch"] is True

    assert result["urls"]["url_count"] == 1
    assert result["urls"]["suspicious_count"] == 1

    assert result["risk"]["score"] == 75
    assert result["risk"]["risk_level"] == "Critical"


def test_safe_email_analysis():
    raw_email = """\
From: support@example.com
To: user@example.com
Subject: Welcome
Message-ID: <welcome123@example.com>
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Welcome to our service.
Visit https://example.com for more information.
"""

    result = PhishingAnalyzer.analyze(raw_email)

    assert result["risk"]["score"] == 0
    assert result["risk"]["risk_level"] == "Low"


def test_empty_email():
    with pytest.raises(ValueError):
        PhishingAnalyzer.analyze("")


def test_invalid_input():
    with pytest.raises(TypeError):
        PhishingAnalyzer.analyze(None)
