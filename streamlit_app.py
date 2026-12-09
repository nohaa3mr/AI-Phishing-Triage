
import streamlit as st

from core.analyzer import PhishingAnalyzer
from integrations.gmail_client import GmailClient


# --------------------------------------------------
# Page configuration
# --------------------------------------------------

st.set_page_config(
    page_title="AI Phishing Triage",
    layout="wide"
)

st.title("AI Phishing Triage System")
st.subheader("SOC Email Investigation Dashboard")

st.info(
    "Investigate suspicious emails using deterministic security "
    "checks, optional AI-assisted triage, and VirusTotal intelligence."
)


# --------------------------------------------------
# Session state
# --------------------------------------------------

if "gmail_emails" not in st.session_state:
    st.session_state.gmail_emails = []

if "analysis_result" not in st.session_state:
    st.session_state.analysis_result = None

if "analysis_source" not in st.session_state:
    st.session_state.analysis_source = None


# --------------------------------------------------
# Dashboard metrics (database integration comes later)
# --------------------------------------------------

col1, col2, col3 = st.columns(3)

col1.metric("Emails Analyzed", 0)
col2.metric("Phishing Detected", 0)
col3.metric("High Risk Emails", 0)

st.caption(
    "Metrics will be connected to saved investigation records "
    "when database history is implemented."
)

st.divider()


# --------------------------------------------------
# Analysis options
# --------------------------------------------------

st.header("Analysis Options")

option1, option2 = st.columns(2)

with option1:
    include_ai = st.checkbox(
        "Enable AI-assisted triage",
        value=False,
        help="Send limited investigation data to OpenAI."
    )

with option2:
    include_virustotal = st.checkbox(
        "Enable VirusTotal analysis",
        value=False,
        help="Check extracted URLs against existing VirusTotal reports."
    )

if include_virustotal:
    st.warning(
        "Privacy notice: Extracted URLs may be sent to VirusTotal. "
        "URLs containing query strings, fragments, or patterns "
        "detected as sensitive will be skipped. Do not submit "
        "confidential URLs without authorization."
    )


# --------------------------------------------------
# Shared analysis function
# --------------------------------------------------

def analyze_email(raw_email, source):
    """Run the existing phishing analysis pipeline."""

    try:
        with st.spinner("Analyzing email..."):

            result = PhishingAnalyzer.analyze(
                raw_email,
                include_ai=include_ai,
                include_virustotal=include_virustotal
            )

        st.session_state.analysis_result = result
        st.session_state.analysis_source = source

        st.success("Email analysis completed successfully!")

    except Exception:
        st.error(
            "Analysis failed. Check your application configuration "
            "and terminal logs for details."
        )


st.header("Gmail Investigation")

st.write(
    "Retrieve recent messages from your Gmail inbox "
    "and investigate them directly."
)

gmail_col1, gmail_col2 = st.columns(2)

with gmail_col1:
    max_emails = st.selectbox(
        "Number of emails to retrieve",
        options=[5, 10, 20, 50],
        index=1
    )

with gmail_col2:
    gmail_query = st.text_input(
        "Gmail search query",
        value="in:inbox",
        help="Examples: in:inbox, is:unread, from:example@gmail.com"
    )

if st.button("Connect / Refresh Gmail", type="primary"):

    try:
        with st.spinner("Connecting to Gmail and retrieving messages..."):

            gmail_client = GmailClient()

            emails = gmail_client.list_email_metadata(
                max_results=max_emails,
                query=gmail_query
            )

            st.session_state.gmail_emails = emails

        st.success(
            f"Successfully retrieved {len(emails)} emails."
        )

    except Exception:
        st.error(
            "Could not retrieve Gmail messages. "
            "Check your OAuth credentials and terminal logs."
        )



emails = st.session_state.gmail_emails

if emails:

    st.subheader("Retrieved Emails")

    st.caption(
        f"{len(emails)} messages available for investigation."
    )

    email_ids = [email["id"] for email in emails]

    email_lookup = {
        email["id"]: email
        for email in emails
    }

    selected_email_id = st.selectbox(
        "Select an email to investigate",
        options=email_ids,
        format_func=lambda email_id: (
            f"{email_lookup[email_id]['subject']} "
            f"— {email_lookup[email_id]['sender']}"
        ),
        key="selected_gmail_email"
    )

    selected_email = email_lookup[selected_email_id]

    with st.container(border=True):

        st.markdown("**Selected Email Details**")

        st.write("**Subject:**", selected_email["subject"])
        st.write("**Sender:**", selected_email["sender"])
        st.write("**Date:**", selected_email["date"])

        if selected_email.get("snippet"):
            st.write("**Preview:**", selected_email["snippet"])

    if st.button(
        "🔍 Analyze Selected Email",
        type="primary",
        key="analyze_gmail"
    ):

        try:
            with st.spinner("Retrieving selected email..."):

                gmail_client = GmailClient()

                message = gmail_client.get_email(
                    selected_email_id
                )

            analyze_email(
                message["raw_email"],
                source="Gmail"
            )

        except Exception:
            st.error(
                "Could not retrieve the selected email. "
                "Check your Gmail connection and terminal logs."
            )

else:

    st.info(
        "No Gmail messages loaded yet. "
        "Click Connect / Refresh Gmail to retrieve your inbox."
    )


# --------------------------------------------------
# Manual email investigation
# --------------------------------------------------

st.divider()

st.header("Manual Email Investigation")

st.write(
    "You can also investigate an email by pasting its raw "
    "email content below."
)

manual_email = st.text_area(
    "Paste suspicious email content:",
    height=250,
    placeholder="Paste the complete raw email here...",
    key="manual_email_input"
)

if st.button(
    "Analyze Manual Email",
    key="analyze_manual",
    type="secondary"
):

    if manual_email.strip():

        analyze_email(
            manual_email,
            source="Manual"
        )

    else:

        st.warning("Please enter an email first.")


# --------------------------------------------------
# Investigation report
# --------------------------------------------------

result = st.session_state.analysis_result

if result:

    st.divider()

    st.header("Investigation Report")

    st.caption(
        f"Analysis source: {st.session_state.analysis_source}"
    )

    # Risk assessment
    st.subheader("Risk Assessment")

    risk = result["risk"]

    col1, col2 = st.columns(2)

    col1.metric(
        "Risk Score",
        f"{risk['score']}/100"
    )

    col2.metric(
        "Risk Level",
        risk["risk_level"]
    )

    # Email details
    with st.expander("Email Details"):
        st.json(result["email"])

    # Header analysis
    with st.expander("Header Analysis"):
        st.json(result["headers"])

    # URL analysis
    with st.expander("URL Analysis"):
        st.json(result["urls"])

    # Risk findings
    with st.expander("Risk Findings", expanded=True):
        st.json(risk["findings"])

    # AI triage
    if include_ai:

        st.subheader("AI-Assisted Triage")

        if result.get("ai_triage_status") == "completed":

            st.json(result.get("ai_triage"))

        else:

            st.warning(
                "AI analysis failed or was unavailable. "
                "Deterministic analysis is still available."
            )

    # VirusTotal
    if include_virustotal:

        st.subheader("VirusTotal Threat Intelligence")

        vt_analysis = result.get("virustotal", {})

        if not vt_analysis.get("enabled", False):

            st.info("VirusTotal analysis was not enabled.")

        else:

            vt_results = vt_analysis.get("results", [])

            if not vt_results:

                st.info(
                    "No valid URLs were available for VirusTotal lookup."
                )

            for item in vt_results:

                with st.expander(
                    f"URL: {item.get('url', 'Unknown URL')}"
                ):

                    status = item.get("status", "error")

                    st.write("**Status:**", status)

                    if status == "completed":

                        col1, col2 = st.columns(2)

                        col1.metric(
                            "Malicious",
                            item.get("malicious", 0)
                        )

                        col2.metric(
                            "Suspicious",
                            item.get("suspicious", 0)
                        )

                        col3, col4 = st.columns(2)

                        col3.metric(
                            "Harmless",
                            item.get("harmless", 0)
                        )

                        col4.metric(
                            "Undetected",
                            item.get("undetected", 0)
                        )

                        st.write(
                            "**Reputation:**",
                            item.get("reputation", 0)
                        )

                        if item.get("permalink"):
                            st.markdown(
                                f"[View VirusTotal Report]"
                                f"({item['permalink']})"
                            )

                    else:

                        st.info(
                            item.get(
                                "message",
                                "No additional information available."
                            )
                        )
