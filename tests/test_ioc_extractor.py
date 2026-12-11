
import pytest

from core.ioc_extractor import IOCExtractor
from core.email_parser import EmailParser


def test_extract_all_ioc_types():
    text = """
    Contact security@evil-example.com
    Visit https://malicious-example.com/login
    Server IP: 192.0.2.10
    MD5: d41d8cd98f00b204e9800998ecf8427e
    SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
    SHA256: e3b0c44298fc1c149afbf4c8996fb924
             27ae41e4649b934ca495991b7852b855
    """

    results = IOCExtractor.extract({"body": text})

    types = {item.ioc_type for item in results}

    assert {
        "url",
        "domain",
        "ip",
        "email",
        "md5",
        "sha1",
        "sha256",
    }.issubset(types)


def test_extract_domain_without_url():
    results = IOCExtractor.extract({
        "body": "Visit suspicious-example.org for details."
    })

    domains = [
        item.normalized_value
        for item in results
        if item.ioc_type == "domain"
    ]

    assert "suspicious-example.org" in domains


def test_extract_ipv4_address():
    results = IOCExtractor.extract({
        "body": "Connection from 192.0.2.15 detected."
    })

    ips = [
        item.normalized_value
        for item in results
        if item.ioc_type == "ip"
    ]

    assert "192.0.2.15" in ips


def test_invalid_ipv4_is_ignored():
    results = IOCExtractor.extract({
        "body": "Invalid address: 999.999.999.999"
    })

    assert not any(
        item.ioc_type == "ip"
        for item in results
    )


def test_duplicate_indicators_are_removed():
    results = IOCExtractor.extract({
        "body": (
            "https://example.com/login "
            "https://example.com/login"
        )
    })

    urls = [
        item for item in results
        if item.ioc_type == "url"
    ]

    assert len(urls) == 1


def test_ioc_source_is_preserved():
    results = IOCExtractor.extract({
        "subject": "Suspicious domain example.org",
        "body": "Contact security@evil.com",
    })

    sources = {item.source for item in results}

    assert "subject" in sources
    assert "body" in sources


def test_extract_from_parsed_email():
    raw_email = """From: attacker@evil.com
To: analyst@example.com
Subject: Urgent security alert

Please visit https://evil-example.com/login
Server address: 192.0.2.20
"""

    parsed_email = EmailParser.parse(raw_email)
    results = IOCExtractor.extract_from_parsed_email(parsed_email)

    assert any(
        item.ioc_type == "url"
        for item in results
    )

    assert any(
        item.ioc_type == "email"
        and item.normalized_value == "attacker@evil.com"
        for item in results
    )

    assert any(
        item.ioc_type == "ip"
        and item.normalized_value == "192.0.2.20"
        for item in results
    )


def test_invalid_input_type():
    with pytest.raises(TypeError):
        IOCExtractor.extract("not a dictionary")
