
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from integrations.openai_client import OpenAIClient
from models.ai_triage import AITriageResult


def make_valid_result():
    return AITriageResult(
        summary="The email contains suspicious characteristics.",
        threat_category="phishing",
        confidence="high",
        suspicious_indicators=["Sender domain mismatch"],
        recommended_actions=["Verify the sender"],
        limitations=["No VirusTotal data available"],
    )


def test_missing_api_key():
    with patch("integrations.openai_client.settings.openai_api_key", ""):
        with pytest.raises(ValueError, match="API key is missing"):
            OpenAIClient()


def test_successful_triage():
    expected_result = make_valid_result()

    mock_client = Mock()
    mock_client.responses.parse.return_value = SimpleNamespace(
        output_parsed=expected_result
    )

    client = OpenAIClient(client=mock_client)
    result = client.generate_triage({
        "risk": {
            "score": 75,
            "risk_level": "Critical",
        }
    })

    assert isinstance(result, AITriageResult)
    assert result.threat_category == "phishing"
    assert result.confidence == "high"

    mock_client.responses.parse.assert_called_once()

    call_args = mock_client.responses.parse.call_args.kwargs

    assert call_args["model"] == client.model
    assert call_args["text_format"] == AITriageResult
    assert call_args["store"] is False


def test_invalid_analysis_context():
    mock_client = Mock()
    client = OpenAIClient(client=mock_client)

    with pytest.raises(TypeError, match="dictionary"):
        client.generate_triage("not a dictionary")

    mock_client.responses.parse.assert_not_called()


def test_empty_structured_response():
    mock_client = Mock()
    mock_client.responses.parse.return_value = SimpleNamespace(
        output_parsed=None
    )

    client = OpenAIClient(client=mock_client)

    with pytest.raises(RuntimeError, match="no structured triage result"):
        client.generate_triage({"risk": {"score": 20}})


def test_api_error():
    from unittest.mock import patch

    class FakeAPIError(Exception):
        pass

    mock_client = Mock()
    mock_client.responses.parse.side_effect = FakeAPIError(
        "Simulated API failure"
    )

    client = OpenAIClient(client=mock_client)

    with patch(
        "integrations.openai_client.APIError",
        FakeAPIError
    ):
        with pytest.raises(
            RuntimeError,
            match="OpenAI API request failed"
        ):
            client.generate_triage({"risk": {"score": 50}})
