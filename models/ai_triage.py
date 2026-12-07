from typing import Literal
from pydantic import BaseModel, Field


ThreatCategory = Literal[
    "phishing",
    "credential_theft",
    "malware",
    "business_email_compromise",
    "spam",
    "suspicious",
    "legitimate",
    "unknown",
]

ConfidenceLevel = Literal[
    "low",
    "medium",
    "high",
]


class AITriageResult(BaseModel):
    summary: str = Field(
        description="A concise explanation of the email's security status."
    )

    threat_category: ThreatCategory

    confidence: ConfidenceLevel

    suspicious_indicators: list[str] = Field(
        default_factory=list,
        description="Suspicious indicators found in the email."
    )

    recommended_actions: list[str] = Field(
        default_factory=list,
        description="Recommended actions for a human security analyst."
    )

    limitations: list[str] = Field(
        default_factory=list,
        description="Important uncertainties or limitations in the analysis."
    )
