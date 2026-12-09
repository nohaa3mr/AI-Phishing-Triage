
import ipaddress
from urllib.parse import urlsplit

from integrations.openai_client import OpenAIClient
from models.ai_triage import AITriageResult


class AITriage:
    """Orchestrates AI-assisted analysis of deterministic email findings."""

    MAX_BODY_LENGTH = 6000

    def __init__(self, openai_client=None):
        self.openai_client = openai_client or OpenAIClient()

    @staticmethod
    def _safe_url(url):
        """Remove URL paths, queries, and fragments before AI transmission."""
        try:
            parsed = urlsplit(url)

            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                return "Invalid or unsupported URL"

            return f"{parsed.scheme}://{parsed.hostname}"

        except (TypeError, ValueError):
            return "Invalid URL"

    @staticmethod
    def _is_private_ip(host):
        """Determine whether a hostname is a private or non-public IP."""
        try:
            address = ipaddress.ip_address(host)
            return not address.is_global
        except ValueError:
            return False

    @classmethod
    def _build_context(cls, report, include_email_body=False):
        """Build a minimal, evidence-aware context for AI analysis."""

        if not isinstance(report, dict):
            raise TypeError("Analysis report must be a dictionary.")

        email = report.get("email", {})
        headers = report.get("headers", {})
        urls = report.get("urls", {})
        risk = report.get("risk", {})

        if not all(
            isinstance(item, dict)
            for item in (email, headers, urls, risk)
        ):
            raise ValueError("Analysis report contains invalid sections.")

        url_items = urls.get("urls", [])

        if not isinstance(url_items, list):
            raise ValueError("URL analysis contains invalid data.")

        analyzed_urls = []

        for item in url_items:
            if not isinstance(item, dict):
                continue

            original_url = item.get("url", "")
            safe_url = cls._safe_url(original_url)

            try:
                host = urlsplit(original_url).hostname
            except (TypeError, ValueError):
                host = None

            analyzed_urls.append({
                "url": safe_url,
                "suspicious": item.get("suspicious", False),
                "is_private_ip": (
                    cls._is_private_ip(host) if host else False
                ),
                "findings": item.get("findings", []),
            })

        received_count = headers.get("received_count", 0)

        context = {
            "subject": email.get("subject"),
            "sender_domain": headers.get("sender_domain"),

            "header_analysis": {
                "spf": headers.get("spf"),
                "dkim": headers.get("dkim"),
                "dmarc": headers.get("dmarc"),
                "sender_mismatch": headers.get("sender_mismatch"),
                "received_count": received_count,
                "findings": headers.get("findings", []),
            },

            "authentication_evidence_reliability": (
                "unverified: authentication results have not been "
                "independently confirmed as provider-generated"
            ),

            "url_analysis": {
                "url_count": urls.get("url_count", 0),
                "suspicious_count": urls.get("suspicious_count", 0),
                "urls": analyzed_urls,
            },

            "investigation_gaps": [],

            "deterministic_risk": {
                "score": risk.get("score"),
                "risk_level": risk.get("risk_level"),
                "findings": risk.get("findings", []),
            },
        }

        if received_count == 0:
            context["investigation_gaps"].append(
                "No Received headers were detected. "
                "Originating mail server information is unavailable."
            )

        if not analyzed_urls:
            context["investigation_gaps"].append(
                "No URLs were available for URL investigation."
            )

        if include_email_body:
            body = email.get("body", "")

            if not isinstance(body, str):
                raise ValueError("Email body must be a string.")

            context["email_body"] = body[:cls.MAX_BODY_LENGTH]

        return context

    def analyze(self, report, include_email_body=False) -> AITriageResult:
        """
        Generate an AI explanation from deterministic findings.

        Email body transmission is disabled by default.
        """

        context = self._build_context(
            report,
            include_email_body=include_email_body,
        )

        return self.openai_client.generate_triage(context)
