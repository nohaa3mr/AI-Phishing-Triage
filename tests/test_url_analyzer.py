
import pytest

from core.url_analyzer import URLAnalyzer


def test_extract_urls():
    text = """
    Visit https://example.com/account.
    Another link: http://test.com/login
    """

    urls = URLAnalyzer.extract_urls(text)

    assert len(urls) == 2
    assert "https://example.com/account" in urls
    assert "http://test.com/login" in urls


def test_detect_ip_address():
    result = URLAnalyzer.analyze_url(
        "http://192.168.1.10/login"
    )

    assert result["valid"] is True
    assert result["is_ip_address"] is True
    assert result["suspicious"] is True


def test_detect_url_shortener():
    result = URLAnalyzer.analyze_url(
        "https://bit.ly/example"
    )

    assert result["is_shortener"] is True
    assert result["suspicious"] is True


def test_detect_at_symbol():
    result = URLAnalyzer.analyze_url(
        "https://example.com@malicious.com/login"
    )

    assert result["contains_at_symbol"] is True
    assert result["domain"] == "malicious.com"
    assert result["suspicious"] is True


def test_https_url():
    result = URLAnalyzer.analyze_url(
        "https://example.com/login"
    )

    assert result["valid"] is True
    assert result["uses_https"] is True
    assert result["suspicious"] is False


def test_http_url():
    result = URLAnalyzer.analyze_url(
        "http://example.com/login"
    )

    assert result["uses_https"] is False
    assert result["suspicious"] is True


def test_analyze_email():
    text = """
    Please verify your account:
    https://bit.ly/verify123
    """

    result = URLAnalyzer.analyze_email(text)

    assert result["url_count"] == 1
    assert result["suspicious_count"] == 1


def test_invalid_input():
    with pytest.raises(TypeError):
        URLAnalyzer.extract_urls(None)
