

from integrations.virustotal_client import VirusTotalClient
from models.virustotal import VirusTotalAnalysis, VirusTotalURLResult

from core.email_parser import EmailParser
from core.header_analyzer import HeaderAnalyzer
from core.url_analyzer import URLAnalyzer
from core.risk_engine import RiskEngine
from core.ai_triage import AITriage

from models import (
    EmailData,
    HeaderAnalysis,
    URLAnalysis,
    RiskAssessment,
    AnalysisReport,
)


class PhishingAnalyzer:

    @classmethod
    def analyze(
        cls,
        raw_email: str,
        *,
        include_ai: bool = False,
        ai_triage=None,
        include_virustotal: bool = False,
        virustotal_client=None,
    ) -> dict:

        # Validate input
        if not isinstance(raw_email, str):
            raise TypeError("Email content must be a string.")

        if not raw_email.strip():
            raise ValueError("Email content cannot be empty.")

        # 1. Parse email
        parsed_email = EmailParser.parse(raw_email)

        # 2. Analyze email headers
        header_results = HeaderAnalyzer.analyze(raw_email)

        # 3. Analyze URLs
        url_results = URLAnalyzer.analyze_email(parsed_email.body)

        # 4. VirusTotal analysis (optional)
        virustotal_results = VirusTotalAnalysis(
            enabled=include_virustotal
        )

        if include_virustotal:

            vt_client = (
                virustotal_client
                if virustotal_client is not None
                else VirusTotalClient()
            )

            for item in url_results["urls"]:

                if not item["valid"]:
                    continue

                try:
                    vt_result = vt_client.lookup_url(item["url"])

                    virustotal_results.results.append(
                        VirusTotalURLResult(
                            url=item["url"],
                            **vt_result
                        )
                    )

                except (ValueError, TypeError):
                    continue

        # 5. Calculate risk score
        risk_results = RiskEngine.calculate(
            header_results,
            url_results
        )

        # 6. Build analysis report
        report = AnalysisReport(
            email=EmailData(
                sender=parsed_email.sender,
                recipient=parsed_email.recipient,
                subject=parsed_email.subject,
                date=parsed_email.date,
                message_id=parsed_email.message_id,
                body=parsed_email.body,
                content_type=parsed_email.content_type,
            ),
            headers=HeaderAnalysis(**header_results),
            urls=URLAnalysis(**url_results),
            risk=RiskAssessment(**risk_results),
            virustotal=virustotal_results,
        )

        # 7. AI-assisted triage (optional)
        if include_ai:
            try:
                triage_engine = (
                    ai_triage
                    if ai_triage is not None
                    else AITriage()
                )

                ai_result = triage_engine.analyze(
                    report.model_dump()
                )

                report.ai_triage = ai_result
                report.ai_triage_status = "completed"

            except Exception:
                report.ai_triage = None
                report.ai_triage_status = "failed"

        # 8. Return report
        return report.model_dump()


    @classmethod
    def analyze(
        cls,
        raw_email: str,
        *,
        include_ai: bool = False,
        ai_triage=None,
        include_virustotal: bool = False,
        virustotal_client=None,
    ) -> dict:

        if not isinstance(raw_email, str):
            raise TypeError("Email content must be a string.")

        if not raw_email.strip():
            raise ValueError("Email content cannot be empty.")

        # Step 1: Parse the email
        parsed_email = EmailParser.parse(raw_email)

        # Step 2: Analyze email headers
        header_results = HeaderAnalyzer.analyze(raw_email)

        # Step 3: Analyze URLs locally
        url_results = URLAnalyzer.analyze_email(parsed_email.body)

        # Step 4: Optional VirusTotal analysis
        virustotal_results = VirusTotalAnalysis(
            enabled=include_virustotal
        )

        if include_virustotal:
            vt_client = (
                virustotal_client
                if virustotal_client is not None
                else VirusTotalClient()
            )

            for item in url_results["urls"]:

                if not item["valid"]:
                    continue

                try:
                    vt_result = vt_client.lookup_url(item["url"])

                    virustotal_results.results.append(
                        VirusTotalURLResult(
                            url=item["url"],
                            **vt_result
                        )
                    )

                except (ValueError, TypeError):
                    continue

        # Step 5: Calculate deterministic risk
        risk_results = RiskEngine.calculate(
            header_results,
            url_results
        )

        # Step 6: Build the analysis report
        report = AnalysisReport(
            email=EmailData(
                sender=parsed_email.sender,
                recipient=parsed_email.recipient,
                subject=parsed_email.subject,
                date=parsed_email.date,
                message_id=parsed_email.message_id,
                body=parsed_email.body,
                content_type=parsed_email.content_type,
            ),
            headers=HeaderAnalysis(**header_results),
            urls=URLAnalysis(**url_results),
            risk=RiskAssessment(**risk_results),
            virustotal=virustotal_results,
        )

        # Step 7: Optional AI triage
        if include_ai:
            try:
                triage_engine = (
                    ai_triage
                    if ai_triage is not None
                    else AITriage()
                )

                ai_result = triage_engine.analyze(
                    report.model_dump()
                )

                report.ai_triage = ai_result
                report.ai_triage_status = "completed"

            except Exception:
                # Preserve deterministic results if AI analysis fails.
                report.ai_triage = None
                report.ai_triage_status = "failed"

        return report.model_dump()
