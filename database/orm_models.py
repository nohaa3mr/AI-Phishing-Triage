
import uuid
from datetime import datetime, timezone, timedelta

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import Base


def utc_now():
    return datetime.now(timezone.utc)


class User(Base):
    """Application users: administrators and analysts."""

    __tablename__ = "users"

    __table_args__ = (
        CheckConstraint(
            "role IN ('admin', 'analyst')",
            name="ck_users_role",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
    )

    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    role: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="analyst",
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    investigations: Mapped[list["Investigation"]] = relationship(
        back_populates="created_by",
        foreign_keys="Investigation.created_by_id",
    )


class OTPChallenge(Base):
    """Temporary, hashed OTP challenge for signup and login."""

    __tablename__ = "otp_challenges"
    user_id: Mapped[uuid.UUID | None] = mapped_column(
    Uuid(as_uuid=True),
    ForeignKey("users.id", ondelete="CASCADE"),
    nullable=True,
    index=True,
)

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
        index=True,
    )

    password_hash: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    otp_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    purpose: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    last_sent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    attempts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
class Email(Base):
    """Email metadata with optional encrypted content retention."""

    __tablename__ = "emails"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    sender: Mapped[str | None] = mapped_column(String(320))
    recipient: Mapped[str | None] = mapped_column(String(320))
    subject: Mapped[str | None] = mapped_column(String(998))
    message_id: Mapped[str | None] = mapped_column(String(998))
    email_date_header: Mapped[str | None] = mapped_column(Text)

    content_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="unknown",
    )

    content_retained: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    encrypted_raw_content: Mapped[bytes | None] = mapped_column(
        LargeBinary,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    investigations: Mapped[list["Investigation"]] = relationship(
        back_populates="email",
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
    Uuid(as_uuid=True),
    ForeignKey("users.id", ondelete="CASCADE"),
    nullable=True,
    index=True,
)


class Investigation(Base):
    """A security investigation associated with an email."""

    __tablename__ = "investigations"

    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'in_progress', 'closed')",
            name="ck_investigations_status",
        ),
        Index("ix_investigations_status", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    email_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("emails.id", ondelete="RESTRICT"),
        nullable=False,
    )

    created_by_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )

    assigned_to_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="open",
    )

    notes: Mapped[str | None] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    email: Mapped["Email"] = relationship(
        back_populates="investigations",
    )

    created_by: Mapped["User"] = relationship(
        back_populates="investigations",
        foreign_keys=[created_by_id],
    )

    analysis_runs: Mapped[list["AnalysisRun"]] = relationship(
        back_populates="investigation",
        cascade="all, delete-orphan",
    )


class AnalysisRun(Base):
    """One execution of the phishing analysis engine."""

    __tablename__ = "analysis_runs"

    __table_args__ = (
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name="ck_analysis_runs_risk_score",
        ),
        CheckConstraint(
            "risk_level IN ('Low', 'Medium', 'High', 'Critical')",
            name="ck_analysis_runs_risk_level",
        ),
        CheckConstraint(
            "ai_triage_status IN ('not_requested', 'completed', 'failed')",
            name="ck_analysis_runs_ai_status",
        ),
        Index("ix_analysis_runs_analyzed_at", "analyzed_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    investigation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
    )

    risk_score: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )

    risk_level: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    ai_triage_status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="not_requested",
    )

    # Contains a sanitized report snapshot.
    # Never put plaintext email bodies in this field.
    report_snapshot: Mapped[dict | None] = mapped_column(
        JSON,
        nullable=True,
    )

    analyzed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    investigation: Mapped["Investigation"] = relationship(
        back_populates="analysis_runs",
    )

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="analysis_run",
        cascade="all, delete-orphan",
    )

    ai_result: Mapped["AITriageRecord | None"] = relationship(
        back_populates="analysis_run",
        cascade="all, delete-orphan",
        uselist=False,
    )

    url_results: Mapped[list["URLScanRecord"]] = relationship(
        back_populates="analysis_run",
        cascade="all, delete-orphan",
    )

    ioc_records: Mapped[list["IOCRecord"]] = relationship(
        back_populates="analysis_run",
        cascade="all, delete-orphan",
    )


class Finding(Base):
    """A finding generated during an analysis run."""

    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    analysis_run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"),
        nullable=False,
    )

    finding_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    description: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    severity: Mapped[str | None] = mapped_column(String(20))
    points: Mapped[int | None] = mapped_column(Integer)

    analysis_run: Mapped["AnalysisRun"] = relationship(
        back_populates="findings",
    )


class AITriageRecord(Base):
    """Optional AI-assisted triage output."""

    __tablename__ = "ai_triage_results"

    __table_args__ = (
        CheckConstraint(
            "confidence IN ('low', 'medium', 'high')",
            name="ck_ai_triage_confidence",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    analysis_run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )

    threat_category: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    confidence: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    summary: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    suspicious_indicators: Mapped[list] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )

    recommended_actions: Mapped[list] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )

    limitations: Mapped[list] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )

    analysis_run: Mapped["AnalysisRun"] = relationship(
        back_populates="ai_result",
    )


class URLScanRecord(Base):
    """Local URL analysis and optional VirusTotal lookup results."""

    __tablename__ = "url_scan_results"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    analysis_run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"),
        nullable=False,
    )

    url: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    domain: Mapped[str | None] = mapped_column(String(253))

    valid: Mapped[bool] = mapped_column(Boolean, default=False)
    suspicious: Mapped[bool] = mapped_column(Boolean, default=False)
    uses_https: Mapped[bool] = mapped_column(Boolean, default=False)
    is_ip_address: Mapped[bool] = mapped_column(Boolean, default=False)
    is_shortener: Mapped[bool] = mapped_column(Boolean, default=False)
    contains_at_symbol: Mapped[bool] = mapped_column(Boolean, default=False)

    findings: Mapped[list] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )

    virustotal_status: Mapped[str | None] = mapped_column(String(30))
    malicious: Mapped[int] = mapped_column(Integer, default=0)
    vt_suspicious: Mapped[int] = mapped_column(Integer, default=0)
    harmless: Mapped[int] = mapped_column(Integer, default=0)
    undetected: Mapped[int] = mapped_column(Integer, default=0)
    reputation: Mapped[int] = mapped_column(Integer, default=0)
    last_analysis_date: Mapped[int | None] = mapped_column(Integer)
    permalink: Mapped[str | None] = mapped_column(Text)

    analysis_run: Mapped["AnalysisRun"] = relationship(
        back_populates="url_results",
    )


class AuditLog(Base):
    """Security-relevant application activity."""

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    action: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    object_type: Mapped[str | None] = mapped_column(String(50))
    object_id: Mapped[str | None] = mapped_column(String(36))

    details: Mapped[dict | None] = mapped_column(JSON)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )


class IOCRecord(Base):
    """An indicator of compromise extracted during an analysis run."""

    __tablename__ = "ioc_records"

    __table_args__ = (
        CheckConstraint(
            "ioc_type IN ('url', 'domain', 'ip', 'email', 'md5', 'sha1', 'sha256')",
            name="ck_ioc_records_type",
        ),
        UniqueConstraint(
            "analysis_run_id",
            "ioc_type",
            "normalized_value",
            name="uq_ioc_per_analysis",
        ),
        Index("ix_ioc_records_normalized_value", "normalized_value"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    analysis_run_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"),
        nullable=False,
    )

    ioc_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    value: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    normalized_value: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    analysis_run: Mapped["AnalysisRun"] = relationship(
        back_populates="ioc_records",
    )

    enrichment_records: Mapped[list["IOCEnrichmentRecord"]] = relationship(
        back_populates="ioc_record",
        cascade="all, delete-orphan",
    )


class IOCEnrichmentRecord(Base):
    """External threat intelligence result for an IOC."""

    __tablename__ = "ioc_enrichment_records"

    __table_args__ = (
        CheckConstraint(
            "provider IN ('virustotal')",
            name="ck_ioc_enrichment_provider",
        ),
        CheckConstraint(
            "status IN ('completed', 'not_found', 'not_configured', "
            "'skipped_privacy', 'rate_limited', 'error')",
            name="ck_ioc_enrichment_status",
        ),
        Index(
            "ix_ioc_enrichment_ioc_created",
            "ioc_record_id",
            "checked_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )

    ioc_record_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ioc_records.id", ondelete="CASCADE"),
        nullable=False,
    )

    provider: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    malicious: Mapped[int | None] = mapped_column(Integer)
    suspicious: Mapped[int | None] = mapped_column(Integer)
    harmless: Mapped[int | None] = mapped_column(Integer)
    undetected: Mapped[int | None] = mapped_column(Integer)

    reputation: Mapped[int | None] = mapped_column(Integer)
    last_analysis_date: Mapped[int | None] = mapped_column(Integer)

    permalink: Mapped[str | None] = mapped_column(Text)
    message: Mapped[str | None] = mapped_column(Text)

    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )

    ioc_record: Mapped["IOCRecord"] = relationship(
        back_populates="enrichment_records",
    )
