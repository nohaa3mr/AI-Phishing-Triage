
import base64
import re
import ipaddress
from urllib.parse import parse_qsl, urlsplit

import requests

from config.settings import settings


class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3/urls"

    SENSITIVE_PATH_PARTS = {
        "reset",
        "reset-password",
        "password-reset",
        "verify",
        "verification",
        "session",
        "sessions",
        "token",
        "auth",
    }

    def __init__(self, api_key=None, timeout=15):
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or timeout <= 0
        ):
            raise ValueError("Timeout must be a positive number.")

        self.api_key = (
            settings.virustotal_api_key
            if api_key is None
            else api_key
        )

        self.timeout = timeout
        self.session = requests.Session()

    @staticmethod
    def _validate_url(url):
        if not isinstance(url, str) or not url:
            raise ValueError("URL must be a non-empty string.")

        if any(ord(char) < 32 or char.isspace() for char in url):
            raise ValueError("URL contains invalid whitespace or control characters.")

        try:
            parsed = urlsplit(url)

            if parsed.scheme.lower() not in {"http", "https"}:
                raise ValueError("Only HTTP and HTTPS URLs are supported.")

            if not parsed.hostname:
                raise ValueError("URL must contain a hostname.")

            if parsed.username is not None or parsed.password is not None:
                raise ValueError("URLs containing credentials are not allowed.")

            # Accessing port validates malformed port values.
            _ = parsed.port

        except ValueError as exc:
            raise ValueError("Invalid URL format.") from exc

    @classmethod
    def _contains_sensitive_data(cls, url):
        parsed = urlsplit(url)

        # Do not disclose query strings or fragments to VirusTotal.
        if parsed.query or parsed.fragment:
            return True

        path_parts = {
            part.lower()
            for part in parsed.path.split("/")
            if part
        }

        if path_parts & cls.SENSITIVE_PATH_PARTS:
            return True

        # Conservatively reject long opaque-looking path segments.
        for part in path_parts:
            if len(part) >= 32 and re.fullmatch(
                r"[A-Za-z0-9_-]+",
                part
            ):
                return True

        return False

    @staticmethod
    def _encode_url(url):
        return base64.urlsafe_b64encode(
            url.encode("utf-8")
        ).decode("ascii").rstrip("=")

    @staticmethod
    def _valid_non_negative_int(value):
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and value >= 0
        )

    def lookup_url(self, url):
        # Validate before making any external request.
        self._validate_url(url)

        if self._contains_sensitive_data(url):
            return {
                "status": "skipped_privacy",
                "message": (
                    "URL was not submitted because it may contain "
                    "sensitive information."
                ),
            }

        if not self.api_key:
            return {
                "status": "not_configured",
                "message": "VirusTotal API key is not configured.",
            }

        url_id = self._encode_url(url)
        endpoint = f"{self.BASE_URL}/{url_id}"

        headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json",
        }

        try:
            response = self.session.get(
                endpoint,
                headers=headers,
                timeout=self.timeout,
                allow_redirects=False,
            )

        except requests.Timeout:
            return {
                "status": "error",
                "message": "VirusTotal request timed out.",
            }

        except requests.ConnectionError:
            return {
                "status": "error",
                "message": "Could not connect to VirusTotal.",
            }

        except requests.RequestException:
            return {
                "status": "error",
                "message": "VirusTotal request failed.",
            }

        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "No existing VirusTotal report was found.",
            }

        if response.status_code in (401, 403):
            return {
                "status": "error",
                "message": "VirusTotal rejected the API key or request.",
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "VirusTotal API rate limit reached.",
            }

        if 300 <= response.status_code < 400:
            return {
                "status": "error",
                "message": "Unexpected redirect from VirusTotal.",
            }

        if response.status_code >= 500:
            return {
                "status": "error",
                "message": "VirusTotal service is temporarily unavailable.",
            }

        if response.status_code != 200:
            return {
                "status": "error",
                "message": (
                    f"VirusTotal returned HTTP {response.status_code}."
                ),
            }

        try:
            payload = response.json()
        except ValueError:
            return {
                "status": "error",
                "message": "VirusTotal returned invalid JSON.",
            }

        if not isinstance(payload, dict):
            return {
                "status": "error",
                "message": "VirusTotal returned an unexpected response.",
            }

        data = payload.get("data")
        if not isinstance(data, dict):
            return {
                "status": "error",
                "message": "VirusTotal response is missing report data.",
            }

        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            return {
                "status": "error",
                "message": "VirusTotal response is missing report attributes.",
            }

        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict):
            stats = {}

        stat_names = (
            "malicious",
            "suspicious",
            "harmless",
            "undetected",
        )

        parsed_stats = {}

        for name in stat_names:
            value = stats.get(name, 0)

            if not self._valid_non_negative_int(value):
                return {
                    "status": "error",
                    "message": "VirusTotal returned invalid analysis statistics.",
                }

            parsed_stats[name] = value

        reputation = attributes.get("reputation", 0)

        if (
            not isinstance(reputation, int)
            or isinstance(reputation, bool)
        ):
            reputation = 0

        last_analysis_date = attributes.get("last_analysis_date")

        if (
            not isinstance(last_analysis_date, int)
            or isinstance(last_analysis_date, bool)
        ):
            last_analysis_date = None

        return {
            "status": "completed",
            **parsed_stats,
            "reputation": reputation,
            "last_analysis_date": last_analysis_date,
            "permalink": (
                f"https://www.virustotal.com/gui/url/{url_id}"
            ),
            "message": None,
        }
    
    def _lookup_indicator(self, endpoint):
        """Retrieve an existing VirusTotal report."""
        if not self.api_key:
            return {
                "status": "not_configured",
                "message": "VirusTotal API key is not configured.",
            }

        headers = {
            "x-apikey": self.api_key,
            "Accept": "application/json",
        }

        try:
            response = self.session.get(
                f"https://www.virustotal.com/api/v3/{endpoint}",
                headers=headers,
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.Timeout:
            return {"status": "error", "message": "VirusTotal request timed out."}
        except requests.ConnectionError:
            return {"status": "error", "message": "Could not connect to VirusTotal."}
        except requests.RequestException:
            return {"status": "error", "message": "VirusTotal request failed."}

        if response.status_code == 404:
            return {"status": "not_found", "message": "No existing report was found."}
        if response.status_code in (401, 403):
            return {"status": "error", "message": "VirusTotal rejected the API key or request."}
        if response.status_code == 429:
            return {"status": "rate_limited", "message": "VirusTotal API rate limit reached."}
        if 300 <= response.status_code < 400 or response.status_code >= 500:
            return {"status": "error", "message": "VirusTotal service request failed."}
        if response.status_code != 200:
            return {"status": "error", "message": f"VirusTotal returned HTTP {response.status_code}."}

        try:
            payload = response.json()
            attributes = payload["data"]["attributes"]
        except (ValueError, TypeError, KeyError):
            return {"status": "error", "message": "Invalid VirusTotal report structure."}

        if not isinstance(attributes, dict):
            return {"status": "error", "message": "Invalid VirusTotal report attributes."}

        stats = attributes.get("last_analysis_stats", {})
        if not isinstance(stats, dict):
            return {"status": "error", "message": "Invalid VirusTotal statistics."}

        parsed_stats = {}
        for name in ("malicious", "suspicious", "harmless", "undetected"):
            value = stats.get(name, 0)
            if not self._valid_non_negative_int(value):
                return {"status": "error", "message": "Invalid VirusTotal analysis statistics."}
            parsed_stats[name] = value

        reputation = attributes.get("reputation", 0)
        if not isinstance(reputation, int) or isinstance(reputation, bool):
            reputation = 0

        last_date = attributes.get("last_analysis_date")
        if not isinstance(last_date, int) or isinstance(last_date, bool):
            last_date = None

        return {
            "status": "completed",
            **parsed_stats,
            "reputation": reputation,
            "last_analysis_date": last_date,
            "permalink": f"https://www.virustotal.com/gui/{endpoint}",
            "message": None,
        }

    def lookup_domain(self, domain):
        if not isinstance(domain, str) or not domain or domain != domain.strip():
            raise ValueError("Invalid domain.")
        if any(char.isspace() for char in domain) or "/" in domain or "://" in domain:
            raise ValueError("Invalid domain.")
        try:
            normalized = domain.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Invalid domain.") from exc
        if len(normalized) > 253 or not normalized or "." not in normalized:
            raise ValueError("Invalid domain.")
        return self._lookup_indicator(f"domains/{normalized}")

    def lookup_ip(self, address):
        if not isinstance(address, str):
            raise ValueError("IP address must be a string.")
        try:
            normalized = str(ipaddress.ip_address(address))
        except ValueError as exc:
            raise ValueError("Invalid IP address.") from exc
        return self._lookup_indicator(f"ip_addresses/{normalized}")

    def lookup_hash(self, file_hash):
        if not isinstance(file_hash, str):
            raise ValueError("File hash must be a string.")
        normalized = file_hash.lower()
        valid_lengths = {32, 40, 64}
        if len(normalized) not in valid_lengths or not re.fullmatch(r"[a-f0-9]+", normalized):
            raise ValueError("Hash must be a valid MD5, SHA-1, or SHA-256.")
        return self._lookup_indicator(f"files/{normalized}")
