
from __future__ import annotations

from typing import Any
from uuid import UUID
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy.orm import Session

from database.orm_models import (
    Email,
    Investigation,
    AnalysisRun,
    Finding,
    AITriageRecord,
    URLScanRecord,
    IOCRecord,
    AuditLog,
)


def _safe_url(url: str) -> str:
    """Remove query parameters and fragments before storing a URL."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _safe_snapshot(data: dict[str, Any]) -> dict[str, Any]:
    """Keep only approved summary fields; never store raw email content."""
    allowed_fields = {
        "risk_score",
        "risk_level",
        "summary",
        "recommendation",
        "total_findings",
        "analyzed_at",
    }
    return {
        key: value
        for key, value in data.items()
        if key in allowed_fields
    }


def save_analysis(
    session: Session,
    *,
    user_id: UUID,
    email_data: dict[str, Any],
    analysis_data: dict[str, Any],
) -> UUID:
    """
    Persist an email investigation and its analysis results.

    email_data:
        sender, recipient, subject, message_id,
        email_date_header, content_type

    analysis_data:
        risk_score, risk_level, findings (list),
        urls (list), ai_triage (optional dict),
        report_snapshot (optional dict)
    """

    try:
        # 1. Save email metadata only.
        email = Email(
            sender=email_data.get("sender"),
            recipient=email_data.get("recipient"),
            subject=email_data.get("subject"),
            message_id=email_data.get("message_id"),
            email_date_header=email_data.get("email_date_header"),
            content_type=email_data.get("content_type", "unknown"),
            content_retained=False,
            encrypted_raw_content=None,
        )
        session.add(email)
        session.flush()

        # 2. Create investigation.
        investigation = Investigation(
            email_id=email.id,
            created_by_id=user_id,
            status="open",
        )
        session.add(investigation)
        session.flush()

        # 3. Create analysis run.
        ai_data = analysis_data.get("ai_triage")
        ai_status = analysis_data.get(
            "ai_triage_status",
            "completed" if ai_data is not None else "not_requested",
        )

        if ai_status not in {"not_requested", "completed", "failed"}:
            raise ValueError("Invalid AI triage status.")

        snapshot = _safe_snapshot(
            analysis_data.get("report_snapshot", {})
        )

        analysis = AnalysisRun(
            investigation_id=investigation.id,
            risk_score=analysis_data["risk_score"],
            risk_level=analysis_data["risk_level"],
            ai_triage_status=ai_status,
            report_snapshot=snapshot,
        )
        session.add(analysis)
        session.flush()

        # 4. Save findings.
        for item in analysis_data.get("findings", []):
            finding = Finding(
                analysis_run_id=analysis.id,
                finding_type=item["finding_type"],
                description=item["description"],
                severity=item.get("severity"),
                points=item.get("points"),
            )
            session.add(finding)

        # 5. Save optional AI triage result.
        if ai_data is not None:
            ai_record = AITriageRecord(
                analysis_run_id=analysis.id,
                threat_category=ai_data["threat_category"],
                confidence=ai_data["confidence"],
                summary=ai_data["summary"],
                suspicious_indicators=ai_data.get(
                    "suspicious_indicators", []
                ),
                recommended_actions=ai_data.get(
                    "recommended_actions", []
                ),
                limitations=ai_data.get("limitations", []),
            )
            session.add(ai_record)

        # 6. Save URL analysis results.
        url_fields = {
            "domain",
            "valid",
            "suspicious",
            "uses_https",
            "is_ip_address",
            "is_shortener",
            "contains_at_symbol",
            "findings",
            "virustotal_status",
            "malicious",
            "vt_suspicious",
            "harmless",
            "undetected",
            "reputation",
            "last_analysis_date",
            "permalink",
        }

        for item in analysis_data.get("urls", []):
            url_values = {
                key: value
                for key, value in item.items()
                if key in url_fields
            }

            url_record = URLScanRecord(
                analysis_run_id=analysis.id,
                url=_safe_url(item["url"]),
                **url_values,
            )
            session.add(url_record)

        # 7. Save extracted IOCs.
        allowed_ioc_types = {
            "url",
            "domain",
            "ip",
            "email",
            "md5",
            "sha1",
            "sha256",
        }

        for item in analysis_data.get("iocs", []):
            ioc_type = item["ioc_type"]

            if ioc_type not in allowed_ioc_types:
                raise ValueError(f"Unsupported IOC type: {ioc_type}")

            ioc_record = IOCRecord(
                analysis_run_id=analysis.id,
                ioc_type=ioc_type,
                value=item["value"],
                normalized_value=item["normalized_value"],
                source=item["source"],
            )
            session.add(ioc_record)
            
           
        # 8. Record the operation in the audit log.
        audit = AuditLog(
            user_id=user_id,
            action="analysis_saved",
            object_type="investigation",
            object_id=str(investigation.id),
            details={
                "risk_score": analysis.risk_score,
                "risk_level": analysis.risk_level,
                "finding_count": len(
                    analysis_data.get("findings", [])
                ),
                "url_count": len(analysis_data.get("urls", [])),
                "ioc_count": len(analysis_data.get("iocs", [])),
            },
        )
        session.add(audit)

        session.commit()

        return investigation.id

    except Exception:
        session.rollback()
        raise
def save_analyzer_report(
    session: Session,
    *,
    user_id: UUID,
    report: dict[str, Any],
) -> UUID:
    from services.analysis_adapter import adapt_analysis_report

    adapted = adapt_analysis_report(report)

    return save_analysis(
        session,
        user_id=user_id,
        email_data=adapted["email_data"],
        analysis_data=adapted["analysis_data"],
    )