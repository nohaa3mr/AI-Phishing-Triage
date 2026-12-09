
from typing import Optional, Literal
from pydantic import BaseModel, Field


AuthenticationStatus = Literal[
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
    "not_found",
]


class HeaderAnalysis(BaseModel):
    """Validated email header analysis results."""

    sender_name: Optional[str] = None
    sender_address: Optional[str] = None
    sender_domain: Optional[str] = None

    reply_to: Optional[str] = None
    reply_to_domain: Optional[str] = None

    return_path: Optional[str] = None
    return_path_domain: Optional[str] = None

    sender_mismatch: bool = False
    missing_message_id: bool = False

    spf: AuthenticationStatus = "not_found"
    dkim: AuthenticationStatus = "not_found"
    dmarc: AuthenticationStatus = "not_found"
    authentication_results_trusted: bool = False

    received_count: int = Field(default=0, ge=0)
    findings: list[str] = Field(default_factory=list)
