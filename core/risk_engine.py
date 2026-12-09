
class RiskEngine:
    """Calculate phishing risk using deterministic security findings."""

    WEIGHTS = {
        "spf_fail": 15,
        "dkim_fail": 10,
        "dmarc_fail": 15,
        "sender_mismatch": 20,
        "missing_message_id": 5,
        "ip_address_url": 20,
        "url_shortener": 10,
        "at_symbol_url": 15,
        "http_url": 5,
    }

    @staticmethod
    def _get_risk_level(score):
        if score >= 75:
            return "Critical"
        if score >= 50:
            return "High"
        if score >= 25:
            return "Medium"
        return "Low"

    @classmethod
    def calculate(cls, header_results, url_results):
        """Calculate a risk score from header and URL analysis."""

        if not isinstance(header_results, dict):
            raise TypeError("Header results must be a dictionary.")

        if not isinstance(url_results, dict):
            raise TypeError("URL results must be a dictionary.")

        score = 0
        findings = []

        def add_finding(key, description):
            nonlocal score
            points = cls.WEIGHTS[key]
            score += points
            findings.append({
                "rule": key,
                "description": description,
                "points": points,
            })

        if header_results.get("authentication_results_trusted") is True:

            if header_results.get("spf") == "fail":
                add_finding("spf_fail", "SPF authentication failed.")

            if header_results.get("dkim") == "fail":
                add_finding("dkim_fail", "DKIM authentication failed.")

            if header_results.get("dmarc") == "fail":
                add_finding("dmarc_fail", "DMARC authentication failed.")


        if header_results.get("sender_mismatch"):
            add_finding(
                "sender_mismatch",
                "Sender and Reply-To addresses do not match."
            )

        if header_results.get("missing_message_id"):
            add_finding(
                "missing_message_id",
                "Message-ID header is missing."
            )

        # URL analysis
        urls = url_results.get("urls", [])

        if not isinstance(urls, list):
            raise ValueError("URL results must contain a list of URLs.")

        for item in urls:
            if not isinstance(item, dict):
                continue

            if not item.get("valid"):
                continue

            if item.get("is_ip_address"):
                add_finding(
                    "ip_address_url",
                    "A URL uses an IP address instead of a domain."
                )

            if item.get("is_shortener"):
                add_finding(
                    "url_shortener",
                    "A URL uses a shortening service."
                )

            if item.get("contains_at_symbol"):
                add_finding(
                    "at_symbol_url",
                    "A URL contains an @ symbol."
                )

            if not item.get("uses_https"):
                add_finding(
                    "http_url",
                    "A URL does not use HTTPS."
                )

        final_score = min(score, 100)

        return {
            "score": final_score,
            "risk_level": cls._get_risk_level(final_score),
            "findings": findings,
            "total_findings": len(findings),
        }
