
from pydantic import BaseModel

from models.email import EmailData
from models.header import HeaderAnalysis
from models.url import URLAnalysis
from models.risk import RiskAssessment


class AnalysisReport(BaseModel):
    """Complete phishing investigation report."""

    email: EmailData
    headers: HeaderAnalysis
    urls: URLAnalysis
    risk: RiskAssessment
