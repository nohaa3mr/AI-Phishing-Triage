
import base64
from urllib.parse import urlsplit

import requests

from config.settings import settings


class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3/urls"

    def __init__(self, api_key=None, timeout=15):
     self.api_key = (
        settings.virustotal_api_key
        if api_key is None
        else api_key
    )
     self.timeout = timeout
     self.session = requests.Session()

    @staticmethod
    def _encode_url(url: str) -> str:
        """Encode a URL as required by VirusTotal's URL report endpoint."""
        return base64.urlsafe_b64encode(
            url.encode("utf-8")
        ).decode("ascii").rstrip("=")

    @staticmethod
    def _validate_url(url: str) -> None:
        if not isinstance(url, str) or not url.strip():
            raise ValueError("URL cannot be empty.")

        parsed = urlsplit(url.strip())

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Only valid HTTP and HTTPS URLs are supported.")

        if parsed.username or parsed.password:
            raise ValueError("URLs containing credentials are not supported.")

    def lookup_url(self, url: str) -> dict:
        """Retrieve an existing VirusTotal URL report."""

        if not self.api_key:
            return {
                "status": "not_configured",
                "message": "VirusTotal API key is not configured.",
            }

        self._validate_url(url)
        encoded_url = self._encode_url(url.strip())

        headers = {"x-apikey": self.api_key}
        endpoint = f"{self.BASE_URL}/{encoded_url}"

        try:
            response = self.session.get(
                endpoint,
                headers=headers,
                timeout=self.timeout,
            )

            if response.status_code == 404:
                return {
                    "status": "not_found",
                    "message": "No existing VirusTotal report was found.",
                }

            if response.status_code == 401:
                return {
                    "status": "error",
                    "message": "VirusTotal API key was rejected.",
                }

            if response.status_code == 429:
                return {
                    "status": "rate_limited",
                    "message": "VirusTotal API rate limit reached.",
                }

            response.raise_for_status()
            payload = response.json()

            attributes = payload.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})

            return {
                "status": "completed",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "reputation": attributes.get("reputation", 0),
                "last_analysis_date": attributes.get("last_analysis_date"),
                "permalink": (
                    f"https://www.virustotal.com/gui/url/{encoded_url}"
                ),
            }

        except requests.Timeout:
            return {
                "status": "error",
                "message": "VirusTotal request timed out.",
            }

        except requests.RequestException:
            return {
                "status": "error",
                "message": "Could not communicate with VirusTotal.",
            }

        except ValueError:
            return {
                "status": "error",
                "message": "VirusTotal returned an invalid response.",
            }
