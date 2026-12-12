
import pytest
from unittest.mock import Mock

from integrations.virustotal_client import VirusTotalClient


@pytest.fixture
def client():
    return VirusTotalClient(api_key="test-key")


@pytest.mark.parametrize(
    ("method", "indicator", "endpoint"),
    [
        ("lookup_domain", "example.com", "domains/example.com"),
        ("lookup_ip", "8.8.8.8", "ip_addresses/8.8.8.8"),
        ("lookup_hash", "a" * 64, f"files/{'a' * 64}"),
    ],
)
def test_indicator_lookup(client, method, indicator, endpoint):
    response = Mock()
    response.status_code = 200
    response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 2,
                    "suspicious": 1,
                    "harmless": 10,
                    "undetected": 5,
                },
                "reputation": -2,
                "last_analysis_date": 1700000000,
            }
        }
    }

    client.session.get = Mock(return_value=response)

    result = getattr(client, method)(indicator)

    assert result["status"] == "completed"
    assert result["malicious"] == 2
    assert result["reputation"] == -2

    assert endpoint in client.session.get.call_args.args[0]


@pytest.mark.parametrize(
    ("method", "value"),
    [
        ("lookup_domain", "https://example.com"),
        ("lookup_ip", "999.999.999.999"),
        ("lookup_hash", "not-a-hash"),
    ],
)
def test_invalid_indicators_are_rejected(client, method, value):
    with pytest.raises(ValueError):
        getattr(client, method)(value)


def test_rate_limit(client):
    response = Mock(status_code=429)
    client.session.get = Mock(return_value=response)

    result = client.lookup_domain("example.com")

    assert result["status"] == "rate_limited"
