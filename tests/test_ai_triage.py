
from unittest.mock import Mock

import pytest

from core.ai_triage import AITriage
from models.ai_triage import AITriageResult


@pytest.fixture
def sample_report():
    return {
        "email": {
            "sender": "attacker@example.com",
            "recipient": "employee@company.com",
            "subject": "Verify your account",
            "body": "Please click this suspicious link.",
        },
        "headers": {
            "sender_domain": "example.com",
            "spf": "fail",
            "dkim": "pass",
            "dmarc": "fail",
            "sender_mismatch": True,
            "findings": ["SPF authentication failed"],
        },
        "urls": {
            "url_count": 1,
            "suspicious_count": 1,
            "urls": [
                {
                    "url": "https://suspicious.example/login?token=secret123",
                    "suspicious": True,
                    "findings": ["Suspicious URL"],
                }
            ],
        },
        "risk": {
            "score": 75,
            "risk_level": "Critical",
            "findings": [],
        },
    }


def test_context_excludes_email_body_by_default(sample_report):
    context = AITriage._build_context(sample_report)

    assert "email_body" not in context
    assert "recipient" not in context["email"] if "email" in context else True
    assert context["subject"] == "Verify your account"


def test_context_includes_body_when_authorized(sample_report):
    context = AITriage._build_context(
        sample_report,
        include_email_body=True,
    )

    assert context["email_body"] == "Please click this suspicious link."


def test_context_removes_url_parameters(sample_report):
    context = AITriage._build_context(sample_report)

    safe_url = context["url_analysis"]["urls"][0]["url"]

    assert safe_url == "https://suspicious.example"
    assert "secret123" not in safe_url


def test_body_is_truncated(sample_report):
    sample_report["email"]["body"] = "A" * 10000

    context = AITriage._build_context(
        sample_report,
        include_email_body=True,
    )

    assert len(context["email_body"]) == 6000


def test_invalid_report():
    with pytest.raises(TypeError):
        AITriage._build_context("not a report")


def test_ai_triage_calls_client(sample_report):
    expected = AITriageResult(
        summary="The email has suspicious characteristics.",
        threat_category="phishing",
        confidence="high",
        suspicious_indicators=["SPF failure"],
        recommended_actions=["Verify the sender"],
        limitations=["No external threat intelligence checked"],
    )

    mock_client = Mock()
    mock_client.generate_triage.return_value = expected

    triage = AITriage(openai_client=mock_client)
    result = triage.analyze(sample_report)

    assert result == expected
    mock_client.generate_triage.assert_called_once()

    sent_context = mock_client.generate_triage.call_args.args[0]
    assert "email_body" not in sent_context

