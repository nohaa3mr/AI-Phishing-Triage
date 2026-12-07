
from core.email_parser import EmailParser


def test_parse_basic_email():
    raw_email = """\
From: security@example.com
To: user@example.com
Subject: Urgent Account Verification
Date: Mon, 7 Dec 2026 10:00:00 +0200
Message-ID: <test123@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Your account has been suspended.
Click here to verify your password.
"""

    result = EmailParser.parse(raw_email)

    assert result.sender == "security@example.com"
    assert result.recipient == "user@example.com"
    assert result.subject == "Urgent Account Verification"
    assert "suspended" in result.body
    assert result.content_type == "text/plain"


def test_empty_email():
    try:
        EmailParser.parse("")
        assert False, "Expected ValueError"
    except ValueError:
        pass
