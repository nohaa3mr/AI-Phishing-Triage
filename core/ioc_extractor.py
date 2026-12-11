import ipaddress
import re
from urllib.parse import urlsplit

from models.ioc import IOC
from core.url_analyzer import URLAnalyzer


class IOCExtractor:
    """Extract and normalize IOCs from email fields and body text."""

    EMAIL_PATTERN = re.compile(
        r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"
    )

    DOMAIN_PATTERN = re.compile(
        r"(?i)(?<![@\w-])"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"[a-z]{2,63}\.?"
        r"(?![\w-])"
    )

    IPV4_PATTERN = re.compile(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
    )

    HASH_PATTERNS = {
       "md5": re.compile(
        r"(?i)(?<![a-f0-9])(?:[a-f0-9]\s*){32}(?![a-f0-9])"
    ),
    "sha1": re.compile(
        r"(?i)(?<![a-f0-9])(?:[a-f0-9]\s*){40}(?![a-f0-9])"
    ),
    "sha256": re.compile(
        r"(?i)(?<![a-f0-9])(?:[a-f0-9]\s*){64}(?![a-f0-9])"
    ),
    }

    @staticmethod
    def _evidence(text: str, start: int, end: int) -> str:
        """Return a short context snippet around an indicator."""
        left = max(0, start - 60)
        right = min(len(text), end + 60)
        return text[left:right].strip()

    @staticmethod
    def _valid_domain(domain: str) -> bool:
        """Perform basic domain syntax validation."""
        domain = domain.rstrip(".").lower()

        if len(domain) > 253:
            return False

        labels = domain.split(".")

        if len(labels) < 2:
            return False

        return all(
            1 <= len(label) <= 63
            and re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                label,
                re.IGNORECASE,
            )
            for label in labels
        )

    @classmethod
    def extract(cls, fields: dict[str, str]) -> list[IOC]:
        """
        Extract IOCs from named email fields.

        Expected keys include sender, recipient, subject and body.
        Values that are missing or not strings are ignored.
        """
        if not isinstance(fields, dict):
            raise TypeError("Email fields must be provided as a dictionary.")

        results = []
        seen = set()

        def add(ioc_type, value, source, evidence, normalized=None):
            normalized = normalized or value

            key = (ioc_type, normalized.lower())

            if key in seen:
                return

            seen.add(key)

            results.append(
                IOC(
                    ioc_type=ioc_type,
                    value=value,
                    normalized_value=normalized,
                    source=source,
                    evidence=evidence,
                )
            )

        for source, text in fields.items():
            if not isinstance(text, str) or not text.strip():
                continue

            # URLs
            urls = URLAnalyzer.extract_urls(text)

            for url in urls:
                add(
                    "url",
                    url,
                    source,
                    url,
                    url,
                )

                try:
                    hostname = urlsplit(url).hostname

                    if hostname:
                        hostname = hostname.lower().rstrip(".")

                        try:
                            ipaddress.ip_address(hostname)
                            add(
                                "ip",
                                hostname,
                                source,
                                url,
                                hostname,
                            )
                        except ValueError:
                            if cls._valid_domain(hostname):
                                add(
                                    "domain",
                                    hostname,
                                    source,
                                    url,
                                    hostname,
                                )
                except ValueError:
                    pass

            # Email addresses
            for match in cls.EMAIL_PATTERN.finditer(text):
                value = match.group()
                add(
                    "email",
                    value,
                    source,
                    cls._evidence(text, match.start(), match.end()),
                    value.lower(),
                )

            # IPv4 addresses
            for match in cls.IPV4_PATTERN.finditer(text):
                value = match.group()

                try:
                    normalized = str(ipaddress.IPv4Address(value))
                except ipaddress.AddressValueError:
                    continue

                add(
                    "ip",
                    value,
                    source,
                    cls._evidence(text, match.start(), match.end()),
                    normalized,
                )

            # Domains not already extracted from URLs
            for match in cls.DOMAIN_PATTERN.finditer(text):
                value = match.group().rstrip(".")
                normalized = value.lower()

                if not cls._valid_domain(normalized):
                    continue

                add(
                    "domain",
                    value,
                    source,
                    cls._evidence(text, match.start(), match.end()),
                    normalized,
                )
            # File hashes
            for hash_type, pattern in cls.HASH_PATTERNS.items():
                for match in pattern.finditer(text):
                    value = re.sub(r"\s+", "", match.group())

                    add(
                        hash_type,
                        value,
                        source,
                        cls._evidence(
                            text,
                            match.start(),
                            match.end(),
                        ),
                        value.lower(),
                    )

        return results

    @classmethod
    def extract_from_parsed_email(cls, parsed_email) -> list[IOC]:
        """Extract IOCs from an EmailParser ParsedEmail object."""
        return cls.extract({
            "sender": parsed_email.sender or "",
            "recipient": parsed_email.recipient or "",
            "subject": parsed_email.subject or "",
            "body": parsed_email.body or "",
        })
