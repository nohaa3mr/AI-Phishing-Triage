
from sqlalchemy import select
from sqlalchemy.orm import Session

from database.orm_models import IOCRecord, IOCEnrichmentRecord
from integrations.virustotal_client import VirusTotalClient


IOC_LOOKUP_METHODS = {
    "url": "lookup_url",
    "domain": "lookup_domain",
    "ip": "lookup_ip",
    "md5": "lookup_hash",
    "sha1": "lookup_hash",
    "sha256": "lookup_hash",
}

ALLOWED_STATUSES = {
    "completed",
    "not_found",
    "not_configured",
    "skipped_privacy",
    "rate_limited",
    "error",
}


def enrich_ioc_record(
    session: Session,
    ioc_record: IOCRecord,
    client: VirusTotalClient,
) -> IOCEnrichmentRecord | None:
    """Look up one supported IOC and persist its VirusTotal result.

    Email addresses and unsupported IOC types are deliberately excluded.
    """

    method_name = IOC_LOOKUP_METHODS.get(ioc_record.ioc_type)

    if method_name is None:
        return None

    indicator = ioc_record.normalized_value or ioc_record.value

    try:
        lookup_method = getattr(client, method_name)
        result = lookup_method(indicator)

    except ValueError:
        result = {
            "status": "error",
            "message": "Invalid indicator format.",
        }

    if not isinstance(result, dict):
        result = {
            "status": "error",
            "message": "Invalid VirusTotal client response.",
        }

    status = result.get("status", "error")

    if status not in ALLOWED_STATUSES:
        status = "error"

    record = IOCEnrichmentRecord(
        ioc_record_id=ioc_record.id,
        provider="virustotal",
        status=status,
        malicious=result.get("malicious"),
        suspicious=result.get("suspicious"),
        harmless=result.get("harmless"),
        undetected=result.get("undetected"),
        reputation=result.get("reputation"),
        last_analysis_date=result.get("last_analysis_date"),
        permalink=result.get("permalink"),
        message=result.get("message"),
    )

    session.add(record)
    return record


def enrich_analysis_iocs(
    session: Session,
    analysis_run_id,
    client: VirusTotalClient | None = None,
) -> list[IOCEnrichmentRecord]:
    """Enrich all supported IOCs belonging to one analysis run.

    Commits all enrichment records together. Rolls back the transaction
    if persistence fails.
    """

    if client is None:
        client = VirusTotalClient()

    ioc_records = session.scalars(
        select(IOCRecord).where(
            IOCRecord.analysis_run_id == analysis_run_id
        )
    ).all()

    enrichment_records = []

    try:
        for ioc_record in ioc_records:
            record = enrich_ioc_record(
                session=session,
                ioc_record=ioc_record,
                client=client,
            )

            if record is not None:
                enrichment_records.append(record)

        session.commit()

    except Exception:
        session.rollback()
        raise

    return enrichment_records
