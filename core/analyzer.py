from core.email_parser import EmailParser
from core.header_analyzer import HeaderAnalyzer
from core.url_analyzer import URLAnalyzer
from core.risk_engine import RiskEngine

from models import (
    EmailData,
    HeaderAnalysis,
    URLAnalysis,
    RiskAssessment,
    AnalysisReport,
)


class PhishingAnalyzer:
    @classmethod
    def analyze(cls, raw_email: str) -> dict:
        if not isinstance(raw_email, str):
            raise TypeError("Email content must be a string.")

        if not raw_email.strip():
            raise ValueError("Email content cannot be empty.")

        # Step 1: Parse the raw email.
        parsed_email = EmailParser.parse(raw_email)

        # Step 2: Analyze email headers.
        header_results = HeaderAnalyzer.analyze(raw_email)

        # Step 3: Extract and analyze URLs.
        url_results = URLAnalyzer.analyze_email(parsed_email.body)

        # Step 4: Calculate the risk score.
        risk_results = RiskEngine.calculate(
            header_results,
            url_results
        )

        # Step 5: Convert results into validated Pydantic models.
        report = AnalysisReport(
            email=EmailData(**{
                "sender": parsed_email.sender,
                "recipient": parsed_email.recipient,
                "subject": parsed_email.subject,
                "date": parsed_email.date,
                "message_id": parsed_email.message_id,
                "body": parsed_email.body,
                "content_type": parsed_email.content_type,
            }),
            headers=HeaderAnalysis(**header_results),
            urls=URLAnalysis(**url_results),
            risk=RiskAssessment(**risk_results),
        )

        # Return a dictionary to preserve compatibility with existing code.
        return report.model_dump()
