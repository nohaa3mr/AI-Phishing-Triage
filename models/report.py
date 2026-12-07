from typing import Literal
from pydantic import BaseModel

from models.email import EmailData
from models.header import HeaderAnalysis
from models.url import URLAnalysis
from models.risk import RiskAssessment
from models.ai_triage import AITriageResult


class AnalysisReport(BaseModel):
    """Complete phishing investigation report."""

    email: EmailData
    headers: HeaderAnalysis
    urls: URLAnalysis
    risk: RiskAssessment

    ai_triage: AITriageResult | None = None
    ai_triage_status: Literal[
        "not_requested",
        "completed",
        "failed"
    ] = "not_requested"
