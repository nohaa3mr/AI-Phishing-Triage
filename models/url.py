
from typing import Optional
from pydantic import BaseModel, Field


class URLResult(BaseModel):
    """Analysis results for one URL."""

    url: str
    valid: bool = False
    domain: Optional[str] = None

    uses_https: bool = False
    is_ip_address: bool = False
    is_shortener: bool = False
    contains_at_symbol: bool = False

    suspicious: bool = False
    findings: list[str] = Field(default_factory=list)


class URLAnalysis(BaseModel):
    """Collection of analyzed URLs."""

    url_count: int = Field(default=0, ge=0)
    urls: list[URLResult] = Field(default_factory=list)
    suspicious_count: int = Field(default=0, ge=0)
