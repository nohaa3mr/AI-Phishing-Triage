
from unittest.mock import Mock, patch

from integrations.virustotal_client import VirusTotalClient


def test_missing_api_key():
    client = VirusTotalClient(api_key="")

    result = client.lookup_url("https://example.com")

    assert result["status"] == "not_configured"


def test_invalid_url():
    client = VirusTotalClient(api_key="test-key")

    try:
        client.lookup_url("ftp://example.com")
        assert False, "Expected ValueError"
    except ValueError:
        pass


@patch("integrations.virustotal_client.requests.Session.get")
def test_successful_url_lookup(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 3,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 5,
                },
                "reputation": -2,
                "last_analysis_date": 1700000000,
            }
        }
    }
    mock_get.return_value = mock_response

    client = VirusTotalClient(api_key="test-key")
    result = client.lookup_url("https://example.com")

    assert result["status"] == "completed"
    assert result["malicious"] == 3
    assert result["suspicious"] == 1
    assert result["harmless"] == 60
    assert result["undetected"] == 5
    assert result["reputation"] == -2


@patch("integrations.virustotal_client.requests.Session.get")
def test_url_not_found(mock_get):
    mock_response = Mock()
    mock_response.status_code = 404
    mock_get.return_value = mock_response

    client = VirusTotalClient(api_key="test-key")
    result = client.lookup_url("https://example.com")

    assert result["status"] == "not_found"


@patch("integrations.virustotal_client.requests.Session.get")
def test_rate_limit(mock_get):
    mock_response = Mock()
    mock_response.status_code = 429
    mock_get.return_value = mock_response

    client = VirusTotalClient(api_key="test-key")
    result = client.lookup_url("https://example.com")

    assert result["status"] == "rate_limited"
