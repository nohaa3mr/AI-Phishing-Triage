
import pytest
from sqlalchemy import create_engine, event, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.base import Base
from database.orm_models import (
    User,
    Email,
    Investigation,
    AnalysisRun,
    Finding,
    AITriageRecord,
    IOCEnrichmentRecord,
    URLScanRecord,
    AuditLog,
    IOCRecord,
)
from services.persistence_service import save_analyzer_report
from services.ioc_enrichment_service import enrich_analysis_iocs


import os

@pytest.fixture
def db_session():
    database_url = os.getenv("TEST_DATABASE_URL")

    if database_url:
        engine = create_engine(database_url)
    else:
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

    if not database_url:
        @event.listens_for(engine, "connect")
        def enable_foreign_keys(dbapi_connection, connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    Base.metadata.create_all(engine)

    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    session = TestingSession()

    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()

@pytest.fixture
def test_user(db_session):
    user = User(
        email="analyst@example.com",
        password_hash="test-hash",
        role="analyst",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def sample_report():
    return {
        "email": {
            "sender": "attacker@example.com",
            "recipient": "analyst@example.com",
            "subject": "Urgent account verification",
            "message_id": "<test-123@example.com>",
            "date": "Tue, 09 Dec 2026 10:00:00 +0000",
            "content_type": "text/plain",
            "body": "This is private email content.",
        },
        "headers": {},
        "urls": {
            "urls": [
                {
                    "url": "https://example.com/login?token=secret#section",
                    "domain": "example.com",
                    "valid": True,
                    "suspicious": True,
                    "uses_https": True,
                    "is_ip_address": False,
                    "is_shortener": False,
                    "contains_at_symbol": False,
                    "findings": ["Suspicious login URL"],
                }
            ]
        },
        "risk": {
            "score": 75,
            "risk_level": "High",
            "total_findings": 1,
            "findings": [
                {
                    "rule": "suspicious_url",
                    "description": "Suspicious URL detected.",
                    "points": 25,
                }
            ],
        },
        "ai_triage": {
            "threat_category": "credential_phishing",
            "confidence": "high",
            "summary": "Likely credential phishing.",
            "suspicious_indicators": ["Urgent language"],
            "recommended_actions": ["Do not click the link"],
            "limitations": [],
        },
        "ai_triage_status": "completed",
        "virustotal": {
            "enabled": False,
            "results": [],
        },
     "iocs": [
    {
        "ioc_type": "domain",
        "value": "evil-example.com",
        "normalized_value": "evil-example.com",
        "source": "email_body",
    }
    ],
    }


def count_records(session, model):
    return session.scalar(select(func.count()).select_from(model))


def test_save_complete_analysis(
    db_session,
    test_user,
    sample_report,
):
    investigation_id = save_analyzer_report(
        db_session,
        user_id=test_user.id,
        report=sample_report,
    )

    investigation = db_session.get(
        Investigation,
        investigation_id,
    )

    assert investigation is not None
    assert investigation.created_by_id == test_user.id
    assert investigation.status == "open"

    assert count_records(db_session, Email) == 1
    assert count_records(db_session, AnalysisRun) == 1
    assert count_records(db_session, Finding) == 1
    assert count_records(db_session, AITriageRecord) == 1
    assert count_records(db_session, URLScanRecord) == 1
    assert count_records(db_session, AuditLog) == 1

    analysis = db_session.scalar(select(AnalysisRun))

    assert analysis.risk_score == 75
    assert analysis.risk_level == "High"
    assert analysis.ai_triage_status == "completed"

    email = db_session.scalar(select(Email))
    assert email.content_retained is False
    assert email.encrypted_raw_content is None

    assert "This is private email content." not in str(
        analysis.report_snapshot
    )
    assert count_records(db_session, IOCRecord) == 1

    ioc = db_session.scalar(select(IOCRecord))
    assert ioc.ioc_type == "domain"
    assert ioc.value == "evil-example.com"
    assert ioc.normalized_value == "evil-example.com"
    assert ioc.source == "email_body"

    url_record = db_session.scalar(select(URLScanRecord))
    assert url_record.url == "https://example.com/login"


def test_failed_ai_status_is_preserved(
    db_session,
    test_user,
    sample_report,
):
    sample_report["ai_triage"] = None
    sample_report["ai_triage_status"] = "failed"

    investigation_id = save_analyzer_report(
        db_session,
        user_id=test_user.id,
        report=sample_report,
    )

    analysis = db_session.scalar(select(AnalysisRun))

    assert analysis.ai_triage_status == "failed"
    assert count_records(db_session, AITriageRecord) == 0


def test_transaction_rolls_back_on_invalid_risk_score(
    db_session,
    test_user,
    sample_report,
):
    sample_report["risk"]["score"] = 150

    with pytest.raises(Exception):
        save_analyzer_report(
            db_session,
            user_id=test_user.id,
            report=sample_report,
        )

    assert count_records(db_session, Email) == 0
    assert count_records(db_session, Investigation) == 0
    assert count_records(db_session, AnalysisRun) == 0
    assert count_records(db_session, AuditLog) == 0


class FakeVirusTotalClient:
    def __init__(self):
        self.calls = []

    def _result(self, method, value):
        self.calls.append((method, value))

        return {
            "status": "completed",
            "malicious": 2,
            "suspicious": 1,
            "harmless": 10,
            "undetected": 5,
            "reputation": -3,
            "last_analysis_date": 1796800000,
            "permalink": "https://www.virustotal.com/gui/test",
            "message": None,
        }

    def lookup_url(self, value):
        return self._result("url", value)

    def lookup_domain(self, value):
        return self._result("domain", value)

    def lookup_ip(self, value):
        return self._result("ip", value)

    def lookup_hash(self, value):
        return self._result("hash", value)


def test_enrichment_routes_supported_iocs(
    db_session,
    test_user,
    sample_report,
):
    investigation_id = save_analyzer_report(
        db_session,
        user_id=test_user.id,
        report=sample_report,
    )

    analysis = db_session.scalar(select(AnalysisRun))

    indicators = [
        ("url", "https://bad.example/login"),
        ("ip", "192.0.2.10"),
        ("md5", "a" * 32),
        ("sha1", "b" * 40),
        ("sha256", "c" * 64),
        ("email", "attacker@example.com"),
    ]

    for ioc_type, value in indicators:
        db_session.add(
            IOCRecord(
                analysis_run_id=analysis.id,
                ioc_type=ioc_type,
                value=value,
                normalized_value=value,
                source="test",
            )
        )

    db_session.commit()

    client = FakeVirusTotalClient()

    records = enrich_analysis_iocs(
        db_session,
        analysis.id,
        client=client,
    )

    assert len(records) == 6  # Existing domain + five supported indicators

    assert len(client.calls) == 6
    assert ("domain", "evil-example.com") in client.calls
    assert ("url", "https://bad.example/login") in client.calls
    assert ("ip", "192.0.2.10") in client.calls
    assert ("hash", "a" * 32) in client.calls
    assert ("hash", "b" * 40) in client.calls
    assert ("hash", "c" * 64) in client.calls

    assert all(
        value != "attacker@example.com"
        for _, value in client.calls
    )

    saved = db_session.scalars(
        select(IOCEnrichmentRecord)
    ).all()

    assert len(saved) == 6
    assert all(record.provider == "virustotal" for record in saved)
    assert all(record.status == "completed" for record in saved)


def test_enrichment_persists_virustotal_results(
    db_session,
    test_user,
    sample_report,
):
    save_analyzer_report(
        db_session,
        user_id=test_user.id,
        report=sample_report,
    )

    analysis = db_session.scalar(select(AnalysisRun))
    client = FakeVirusTotalClient()

    records = enrich_analysis_iocs(
        db_session,
        analysis.id,
        client=client,
    )

    assert len(records) == 1

    saved = db_session.scalar(
        select(IOCEnrichmentRecord)
    )

    assert saved.status == "completed"
    assert saved.malicious == 2
    assert saved.suspicious == 1
    assert saved.harmless == 10
    assert saved.undetected == 5
    assert saved.reputation == -3
    assert saved.last_analysis_date == 1796800000
    assert saved.permalink == "https://www.virustotal.com/gui/test"


def test_enrichment_handles_invalid_indicator(
    db_session,
    test_user,
    sample_report,
):
    save_analyzer_report(
        db_session,
        user_id=test_user.id,
        report=sample_report,
    )

    analysis = db_session.scalar(select(AnalysisRun))

    class InvalidClient:
        def lookup_domain(self, value):
            raise ValueError("Invalid domain.")

    records = enrich_analysis_iocs(
        db_session,
        analysis.id,
        client=InvalidClient(),
    )

    assert len(records) == 1
    assert records[0].status == "error"
    assert records[0].message == "Invalid indicator format."

