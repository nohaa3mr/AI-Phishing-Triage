
from email import policy
from email.parser import Parser
from html.parser import HTMLParser
from dataclasses import dataclass
from typing import Optional


class HTMLTextExtractor(HTMLParser):
    """Extract readable text from HTML email content."""

    def __init__(self):
        super().__init__()
        self.text_parts = []

    def handle_data(self, data):
        text = data.strip()
        if text:
            self.text_parts.append(text)

    def get_text(self):
        return " ".join(self.text_parts)


@dataclass
class ParsedEmail:
    sender: Optional[str]
    recipient: Optional[str]
    subject: Optional[str]
    date: Optional[str]
    message_id: Optional[str]
    body: str
    content_type: str


class EmailParser:
    """Parse raw RFC 822 email messages."""

    @staticmethod
    def _extract_body(message):
        plain_text = []
        html_text = []

        parts = message.walk() if message.is_multipart() else [message]

        for part in parts:
            if part.get_content_maintype() == "multipart":
                continue

            if part.get_content_disposition() == "attachment":
                continue

            content_type = part.get_content_type()

            try:
                content = part.get_content()
            except (LookupError, UnicodeDecodeError, AttributeError):
                continue

            if not isinstance(content, str):
                continue

            if content_type == "text/plain":
                plain_text.append(content)

            elif content_type == "text/html":
                extractor = HTMLTextExtractor()
                extractor.feed(content)
                html_text.append(extractor.get_text())

        if plain_text:
            return "\n".join(plain_text), "text/plain"

        if html_text:
            return "\n".join(html_text), "text/html"

        return "", "unknown"

    @classmethod
    def parse(cls, raw_email: str) -> ParsedEmail:
        if not isinstance(raw_email, str):
            raise TypeError("Email content must be a string.")

        if not raw_email.strip():
            raise ValueError("Email content cannot be empty.")

        message = Parser(policy=policy.default).parsestr(raw_email)

        body, content_type = cls._extract_body(message)

        return ParsedEmail(
            sender=message.get("From"),
            recipient=message.get("To"),
            subject=message.get("Subject"),
            date=message.get("Date"),
            message_id=message.get("Message-ID"),
            body=body,
            content_type=content_type
        )
