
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
        """Keep the URL origin while removing potentially sensitive paths and parameters."""
        try:
            parsed = urlsplit(url)

            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                return "Invalid or unsupported URL"

            return f"{parsed.scheme}://{parsed.hostname}"
        except (TypeError, ValueError):
            return "Invalid URL"

    @classmethod
    def _build_context(cls, report, include_email_body=False):
        """Build a minimal context from the deterministic analysis report."""

        if not isinstance(report, dict):
            raise TypeError("Analysis report must be a dictionary.")

        email = report.get("email", {})
        headers = report.get("headers", {})
        urls = report.get("urls", {})
        risk = report.get("risk", {})

        if not all(isinstance(item, dict) for item in (email, headers, urls, risk)):
            raise ValueError("Analysis report contains invalid sections.")

        context = {
            "subject": email.get("subject"),
            "sender_domain": headers.get("sender_domain"),
            "header_analysis": {
                "spf": headers.get("spf"),
                "dkim": headers.get("dkim"),
                "dmarc": headers.get("dmarc"),
                "sender_mismatch": headers.get("sender_mismatch"),
                "findings": headers.get("findings", []),
            },
            "url_analysis": {
                "url_count": urls.get("url_count", 0),
                "suspicious_count": urls.get("suspicious_count", 0),
                "urls": [
                    {
                        "url": cls._safe_url(item.get("url", "")),
                        "suspicious": item.get("suspicious", False),
                        "findings": item.get("findings", []),
                    }
                    for item in urls.get("urls", [])
                    if isinstance(item, dict)
                ],
            },
            "deterministic_risk": {
                "score": risk.get("score"),
                "risk_level": risk.get("risk_level"),
                "findings": risk.get("findings", []),
            },
        }

        if include_email_body:
            body = email.get("body", "")

            if not isinstance(body, str):
                raise ValueError("Email body must be a string.")

            context["email_body"] = body[:cls.MAX_BODY_LENGTH]

        return context

    def analyze(self, report, include_email_body=False) -> AITriageResult:
        """
        Generate an AI explanation from an existing deterministic report.

        Email body transmission is disabled by default to reduce exposure
        of potentially sensitive email content.
        """

        context = self._build_context(
            report,
            include_email_body=include_email_body,
        )

        return self.openai_client.generate_triage(context)
