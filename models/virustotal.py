
from typing import Literal
from pydantic import BaseModel, Field


VirusTotalStatus = Literal[
    "completed",
    "not_found",
    "not_configured",
    "rate_limited",
    "error",
    "skipped_privacy",
]


class VirusTotalURLResult(BaseModel):
    url: str
    status: VirusTotalStatus
    malicious: int = Field(default=0, ge=0)
    suspicious: int = Field(default=0, ge=0)
    harmless: int = Field(default=0, ge=0)
    undetected: int = Field(default=0, ge=0)
    reputation: int = 0
    last_analysis_date: int | None = None
    permalink: str | None = None
    message: str | None = None


class VirusTotalAnalysis(BaseModel):
    enabled: bool = False
    results: list[VirusTotalURLResult] = Field(default_factory=list)
