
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

def test_context_marks_authentication_as_unverified(sample_report):
    context = AITriage._build_context(sample_report)

    assert context["authentication_evidence_reliability"].startswith(
        "unverified"
    )


def test_context_includes_received_count(sample_report):
    sample_report["headers"]["received_count"] = 0

    context = AITriage._build_context(sample_report)

    assert context["header_analysis"]["received_count"] == 0


def test_context_detects_missing_received_headers(sample_report):
    sample_report["headers"]["received_count"] = 0

    context = AITriage._build_context(sample_report)

    assert any(
        "No Received headers" in gap
        for gap in context["investigation_gaps"]
    )


def test_context_identifies_private_ip(sample_report):
    sample_report["urls"]["urls"][0]["url"] = (
        "http://192.168.1.10/login"
    )

    context = AITriage._build_context(sample_report)

    url = context["url_analysis"]["urls"][0]

    assert url["is_private_ip"] is True
    assert url["url"] == "http://192.168.1.10"


def test_context_identifies_public_ip(sample_report):
    sample_report["urls"]["urls"][0]["url"] = (
        "https://8.8.8.8/example"
    )

    context = AITriage._build_context(sample_report)

    url = context["url_analysis"]["urls"][0]

    assert url["is_private_ip"] is False


def test_context_rejects_invalid_url_list(sample_report):
    sample_report["urls"]["urls"] = "invalid"

    with pytest.raises(ValueError):
        AITriage._build_context(sample_report)
