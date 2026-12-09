import pytest
from models.ai_triage import AITriageResult
from core.analyzer import PhishingAnalyzer

def test_ai_is_disabled_by_default():
    result = PhishingAnalyzer.analyze(
        "From: test@example.com\n"
        "Subject: Test\n\n"
        "Hello."
    )

    assert result["ai_triage"] is None
    assert result["ai_triage_status"] == "not_requested"


def test_ai_triage_success():
    class FakeAITriage:
        def analyze(self, report):
            return AITriageResult(
                summary="Suspicious email detected.",
                threat_category="phishing",
                confidence="high",
                suspicious_indicators=["Suspicious sender"],
                recommended_actions=["Investigate the sender"],
                limitations=["No attachment analysis performed"],
            )

    result = PhishingAnalyzer.analyze(
        "From: test@example.com\n"
        "Subject: Verify Account\n\n"
        "Please verify your account.",
        include_ai=True,
        ai_triage=FakeAITriage(),
    )

    assert result["ai_triage_status"] == "completed"
    assert result["ai_triage"]["threat_category"] == "phishing"

    # AI must not replace the deterministic risk score.
    assert isinstance(result["risk"]["score"], int)


def test_ai_failure_preserves_deterministic_analysis():
    class FailingAITriage:
        def analyze(self, report):
            raise RuntimeError("Simulated API failure")

    result = PhishingAnalyzer.analyze(
        "From: test@example.com\n"
        "Subject: Test\n\n"
        "Hello.",
        include_ai=True,
        ai_triage=FailingAITriage(),
    )

    assert result["ai_triage"] is None
    assert result["ai_triage_status"] == "failed"
    assert "risk" in result
    assert "headers" in result
    assert "urls" in result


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
    assert result["risk"]["score"] == 45
    assert result["risk"]["risk_level"] == "Medium"
    assert result["headers"]["spf"] == "fail"
    assert result["headers"]["dmarc"] == "fail"
    assert result["headers"]["authentication_results_trusted"] is False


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
