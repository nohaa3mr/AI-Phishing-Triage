
import pytest

from core.header_analyzer import HeaderAnalyzer


def test_header_analysis_with_failed_authentication():
    raw_email = """\
From: Security <security@example.com>
To: user@example.com
Reply-To: attacker@malicious.com
Message-ID: <test123@example.com>
Authentication-Results: mx.example.com; spf=fail; dkim=pass; dmarc=fail

Your account needs verification.
"""

    result = HeaderAnalyzer.analyze(raw_email)

    assert result["sender_domain"] == "example.com"
    assert result["reply_to_domain"] == "malicious.com"
    assert result["sender_mismatch"] is True
    assert result["spf"] == "fail"
    assert result["dkim"] == "pass"
    assert result["dmarc"] == "fail"
    assert len(result["findings"]) >= 3


def test_missing_message_id():
    raw_email = """\
From: user@example.com
To: recipient@example.com

Hello.
"""

    result = HeaderAnalyzer.analyze(raw_email)

    assert result["missing_message_id"] is True
    assert "Message-ID header is missing." in result["findings"]


def test_empty_email():
    with pytest.raises(ValueError):
        HeaderAnalyzer.analyze("")


def test_invalid_input_type():
    with pytest.raises(TypeError):
        HeaderAnalyzer.analyze(None)
