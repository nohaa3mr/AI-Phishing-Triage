
from typing import Any


def adapt_analysis_report(report: dict[str, Any]) -> dict[str, Any]:
    """Convert PhishingAnalyzer output into the persistence service format."""

    email = report["email"]
    risk = report["risk"]
    urls = report.get("urls", {})
    virustotal = report.get("virustotal", {})
    ai = report.get("ai_triage")
    iocs = report.get("iocs", [])

    vt_results = {
        item["url"]: item
        for item in virustotal.get("results", [])
    }

    adapted_urls = []

    for item in urls.get("urls", []):
        vt = vt_results.get(item["url"], {})

        adapted_urls.append({
            "url": item["url"],
            "domain": item.get("domain"),
            "valid": item.get("valid", False),
            "suspicious": item.get("suspicious", False),
            "uses_https": item.get("uses_https", False),
            "is_ip_address": item.get("is_ip_address", False),
            "is_shortener": item.get("is_shortener", False),
            "contains_at_symbol": item.get("contains_at_symbol", False),
            "findings": item.get("findings", []),
            "virustotal_status": vt.get("status"),
            "malicious": vt.get("malicious", 0),
            "vt_suspicious": vt.get("suspicious", 0),
            "harmless": vt.get("harmless", 0),
            "undetected": vt.get("undetected", 0),
            "reputation": vt.get("reputation", 0),
            "last_analysis_date": vt.get("last_analysis_date"),
            "permalink": vt.get("permalink"),
        })

    adapted_findings = [
        {
            "finding_type": item["rule"],
            "description": item["description"],
            "points": item["points"],
            "severity": None,
        }
        for item in risk.get("findings", [])
    ]

    adapted_ai = None

    if ai is not None:
        adapted_ai = {
            "threat_category": ai["threat_category"],
            "confidence": ai["confidence"],
            "summary": ai["summary"],
            "suspicious_indicators": ai.get("suspicious_indicators", []),
            "recommended_actions": ai.get("recommended_actions", []),
            "limitations": ai.get("limitations", []),
        }

    return {
        "email_data": {
            "sender": email.get("sender"),
            "recipient": email.get("recipient"),
            "subject": email.get("subject"),
            "message_id": email.get("message_id"),
            "email_date_header": email.get("date"),
            "content_type": email.get("content_type", "unknown"),
        },
        "analysis_data": {
            "risk_score": risk["score"],
            "risk_level": risk["risk_level"],
            "findings": adapted_findings,
            "urls": adapted_urls,
            "iocs": [
                {
                    "ioc_type": item["ioc_type"],
                    "value": item["value"],
                    "normalized_value": item["normalized_value"],
                    "source": item["source"],
                }
                for item in iocs
            ],
            "ai_triage": adapted_ai,
            "ai_triage_status": report.get(
                "ai_triage_status", "not_requested"
            ),
            "report_snapshot": {
                "risk_score": risk["score"],
                "risk_level": risk["risk_level"],
                "total_findings": risk.get("total_findings", 0),
                "summary": ai.get("summary") if ai else None,
            },
        },
    }
