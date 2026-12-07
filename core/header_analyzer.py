
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr


class HeaderAnalyzer:
    """Analyze email headers for suspicious inconsistencies."""

    @staticmethod
    def _get_domain(address):
        """Extract the domain from an email address."""
        address = address.strip().lower()

        if "@" not in address:
            return None

        return address.rsplit("@", 1)[1].strip(".")

    @staticmethod
    def _extract_authentication_result(headers, mechanism):
        """Extract SPF, DKIM, or DMARC result from authentication headers."""
        pattern = rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)"

        for header in headers:
            match = re.search(pattern, header, re.IGNORECASE)
            if match:
                return match.group(1).lower()

        return "not_found"

    @classmethod
    def analyze(cls, raw_email):
        """Analyze raw email headers and return structured findings."""

        if not isinstance(raw_email, str):
            raise TypeError("Email content must be a string.")

        if not raw_email.strip():
            raise ValueError("Email content cannot be empty.")

        message = Parser(policy=policy.default).parsestr(raw_email)

        sender_name, sender_address = parseaddr(message.get("From", ""))
        reply_name, reply_address = parseaddr(message.get("Reply-To", ""))
        return_path = parseaddr(message.get("Return-Path", ""))[1]

        sender_domain = cls._get_domain(sender_address)
        reply_domain = cls._get_domain(reply_address)
        return_path_domain = cls._get_domain(return_path)

        authentication_headers = message.get_all(
            "Authentication-Results", []
        )

        auth_values = [str(header) for header in authentication_headers]

        spf = cls._extract_authentication_result(auth_values, "spf")
        dkim = cls._extract_authentication_result(auth_values, "dkim")
        dmarc = cls._extract_authentication_result(auth_values, "dmarc")

        findings = []

        if not sender_address:
            findings.append("Missing or invalid sender address.")

        if not message.get("Message-ID"):
            findings.append("Message-ID header is missing.")

        sender_mismatch = False

        if sender_address and reply_address:
            sender_mismatch = sender_address.lower() != reply_address.lower()

            if sender_mismatch:
                findings.append(
                    "Reply-To address differs from the sender address."
                )

        if spf == "fail":
            findings.append("SPF authentication failed.")

        if dkim == "fail":
            findings.append("DKIM authentication failed.")

        if dmarc == "fail":
            findings.append("DMARC authentication failed.")

        if return_path_domain and sender_domain:
            if return_path_domain != sender_domain:
                findings.append(
                    "Return-Path domain differs from sender domain."
                )

        return {
            "sender_name": sender_name or None,
            "sender_address": sender_address or None,
            "sender_domain": sender_domain,
            "reply_to": reply_address or None,
            "reply_to_domain": reply_domain,
            "return_path": return_path or None,
            "return_path_domain": return_path_domain,
            "sender_mismatch": sender_mismatch,
            "missing_message_id": not bool(message.get("Message-ID")),
            "spf": spf,
            "dkim": dkim,
            "dmarc": dmarc,
            "received_count": len(message.get_all("Received", [])),
            "findings": findings
        }
