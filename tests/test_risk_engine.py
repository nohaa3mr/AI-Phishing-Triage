
import pytest

from core.risk_engine import RiskEngine


def test_low_risk_email():
    headers = {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
        "sender_mismatch": False,
        "missing_message_id": False,
        "authentication_results_trusted": True
    }

    urls = {"urls": []}

    result = RiskEngine.calculate(headers, urls)

    assert result["score"] == 0
    assert result["risk_level"] == "Low"


def test_high_risk_email():
    headers = {
        "spf": "fail",
        "dkim": "pass",
        "dmarc": "fail",
        "sender_mismatch": True,
        "missing_message_id": False,
        "authentication_results_trusted": True
    }

    urls = {"urls": []}

    result = RiskEngine.calculate(headers, urls)

    assert result["score"] == 50
    assert result["risk_level"] == "High"


def test_suspicious_url_scoring():
    headers = {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
        "sender_mismatch": False,
        "missing_message_id": False,
        "authentication_results_trusted": True
    }

    urls = {
        "urls": [
            {
                "valid": True,
                "is_ip_address": True,
                "is_shortener": True,
                "contains_at_symbol": False,
                "uses_https": False,
            }
        ]
    }

    result = RiskEngine.calculate(headers, urls)

    assert result["score"] == 35
    assert result["risk_level"] == "Medium"


def test_score_is_capped_at_100():
    headers = {
        "spf": "fail",
        "dkim": "fail",
        "dmarc": "fail",
        "authentication_results_trusted": True,
        "sender_mismatch": True,
        "missing_message_id": True,
    }

    urls = {
        "urls": [
            {
                "valid": True,
                "is_ip_address": True,
                "is_shortener": True,
                "contains_at_symbol": True,
                "uses_https": False,
            }
        ]
    }

    result = RiskEngine.calculate(headers, urls)

    assert result["score"] == 100
    assert result["risk_level"] == "Critical"
def test_invalid_input():
    with pytest.raises(TypeError):
        RiskEngine.calculate(None, {})


def test_invalid_url_results():
    with pytest.raises(ValueError):
        RiskEngine.calculate({}, {"urls": "invalid"})

def test_untrusted_authentication_failures_do_not_affect_score():
    headers = {
        "spf": "fail",
        "dkim": "fail",
        "dmarc": "fail",
        "authentication_results_trusted": False,
        "sender_mismatch": False,
        "missing_message_id": False,
    }

    result = RiskEngine.calculate(headers, {"urls": []})

    assert result["score"] == 0
    assert result["findings"] == []


def test_trusted_authentication_failures_affect_score():
    headers = {
        "spf": "fail",
        "dkim": "fail",
        "dmarc": "fail",
        "authentication_results_trusted": True,
        "sender_mismatch": False,
        "missing_message_id": False,
    }

    result = RiskEngine.calculate(headers, {"urls": []})

    assert result["score"] == 40
    assert result["risk_level"] == "Medium"
