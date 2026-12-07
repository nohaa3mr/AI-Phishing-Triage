
import pytest
from pydantic import ValidationError

from models import (
    EmailData,
    HeaderAnalysis,
    URLAnalysis,
    RiskAssessment,
    AnalysisReport,
)


def test_email_model():
    email = EmailData(
        sender="security@example.com",
        subject="Account verification",
        body="Please verify your account."
    )

    assert email.sender == "security@example.com"
    assert email.content_type == "unknown"


def test_header_model():
    headers = HeaderAnalysis(
        sender_mismatch=True,
        spf="fail",
        dkim="pass",
        dmarc="fail"
    )

    assert headers.sender_mismatch is True
    assert headers.spf == "fail"


def test_url_model():
    urls = URLAnalysis(
        url_count=1,
        suspicious_count=1,
        urls=[
            {
                "url": "http://192.168.1.10/login",
                "valid": True,
                "is_ip_address": True,
                "suspicious": True
            }
        ]
    )

    assert urls.url_count == 1
    assert urls.urls[0].is_ip_address is True


def test_risk_model():
    risk = RiskAssessment(
        score=75,
        risk_level="Critical",
        findings=[
            {
                "rule": "spf_fail",
                "description": "SPF authentication failed.",
                "points": 15
            }
        ],
        total_findings=1
    )

    assert risk.score == 75
    assert risk.risk_level == "Critical"


def test_invalid_risk_score():
    with pytest.raises(ValidationError):
        RiskAssessment(
            score=120,
            risk_level="Critical"
        )


def test_complete_report():
    report = AnalysisReport(
        email={"sender": "security@example.com"},
        headers={"spf": "pass"},
        urls={"url_count": 0},
        risk={"score": 0, "risk_level": "Low"}
    )

    assert report.email.sender == "security@example.com"
    assert report.risk.score == 0
