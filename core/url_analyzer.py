
import ipaddress
import re
from urllib.parse import urlsplit


class URLAnalyzer:
    """Extract and inspect URLs found in email content."""

    URL_PATTERN = re.compile(
        r"""(?i)\b(?:https?://|www\.)[^\s<>"']+"""
    )

    SHORTENERS = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "ow.ly",
        "buff.ly",
        "rebrand.ly",
    }

    @classmethod
    def extract_urls(cls, text):
        """Extract unique URLs from text."""
        if not isinstance(text, str):
            raise TypeError("Email content must be a string.")

        matches = cls.URL_PATTERN.findall(text)

        urls = []
        for url in matches:
            url = url.rstrip(".,;:!?) ]}")

            if url.lower().startswith("www."):
                url = "http://" + url

            if url not in urls:
                urls.append(url)

        return urls

    @staticmethod
    def _is_ip_address(hostname):
        """Check whether the hostname is an IPv4 or IPv6 address."""
        try:
            ipaddress.ip_address(hostname)
            return True
        except ValueError:
            return False

    @classmethod
    def analyze_url(cls, url):
        """Analyze one URL without connecting to it."""

        result = {
            "url": url,
            "valid": False,
            "domain": None,
            "uses_https": False,
            "is_ip_address": False,
            "is_shortener": False,
            "contains_at_symbol": False,
            "suspicious": False,
            "findings": [],
        }

        try:
            parsed = urlsplit(url)

            if parsed.scheme not in {"http", "https"}:
                result["findings"].append("Unsupported URL scheme.")
                return result

            if not parsed.hostname:
                result["findings"].append("URL has no valid hostname.")
                return result

            hostname = parsed.hostname.lower().rstrip(".")

            # Accessing port also validates malformed port values.
            parsed.port

            result["valid"] = True
            result["domain"] = hostname
            result["uses_https"] = parsed.scheme == "https"

            result["is_ip_address"] = cls._is_ip_address(hostname)

            result["is_shortener"] = hostname in cls.SHORTENERS

            result["contains_at_symbol"] = "@" in url

            if result["is_ip_address"]:
                result["findings"].append(
                    "URL uses an IP address instead of a domain name."
                )

            if result["is_shortener"]:
                result["findings"].append(
                    "URL uses a known URL shortening service."
                )

            if result["contains_at_symbol"]:
                result["findings"].append(
                    "URL contains an @ symbol, which can obscure its destination."
                )

            if not result["uses_https"]:
                result["findings"].append(
                    "URL does not use HTTPS."
                )

            result["suspicious"] = bool(result["findings"])

        except ValueError:
            result["findings"].append("Malformed URL.")

        return result

    @classmethod
    def analyze_email(cls, email_text):
        """Extract and analyze all URLs in an email body."""

        urls = cls.extract_urls(email_text)

        results = [
            cls.analyze_url(url)
            for url in urls
        ]

        return {
            "url_count": len(urls),
            "urls": results,
            "suspicious_count": sum(
                1 for item in results if item["suspicious"]
            ),
        }
