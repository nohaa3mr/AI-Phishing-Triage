
from typing import Literal
from pydantic import BaseModel, Field


RiskLevel = Literal["Low", "Medium", "High", "Critical"]


class RiskFinding(BaseModel):
    """One rule-based risk finding."""

    rule: str
    description: str
    points: int = Field(ge=0)


class RiskAssessment(BaseModel):
    """Final deterministic risk assessment."""

    score: int = Field(ge=0, le=100)
    risk_level: RiskLevel

    findings: list[RiskFinding] = Field(default_factory=list)
    total_findings: int = Field(default=0, ge=0)
