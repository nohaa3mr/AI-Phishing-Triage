
import streamlit as st
from core.analyzer import PhishingAnalyzer

st.set_page_config(
    page_title="AI Phishing Triage",
    layout="wide"
)

st.title("AI Phishing Triage System")
st.subheader("SOC Email Investigation Dashboard")

st.info(
    "Investigate suspicious emails using deterministic "
    "security checks and optional AI-assisted triage."
)

st.metric("Emails Analyzed", 0)
st.metric("Phishing Detected", 0)
st.metric("High Risk Emails", 0)

st.divider()

st.header("Email Investigation")

# Step 1: Get the email input FIRST.
email_input = st.text_area(
    "Paste suspicious email content:",
    height=250,
    placeholder="Paste email content here..."
)

# Step 2: AI option.
include_ai = st.checkbox(
    "Enable AI-assisted triage",
    value=False,
    help="Send limited email investigation data to OpenAI."
)

# Step 3: Analyze the email.
if st.button("Analyze Email"):

    if email_input.strip():

        try:
            with st.spinner("Analyzing email..."):

                result = PhishingAnalyzer.analyze(
                    email_input,
                    include_ai=include_ai
                )

            st.success("Analysis completed successfully!")

            # Risk assessment
            st.header("Risk Assessment")

            col1, col2 = st.columns(2)

            col1.metric(
                "Risk Score",
                f"{result['risk']['score']}/100"
            )

            col2.metric(
                "Risk Level",
                result["risk"]["risk_level"]
            )

            # Email details
            st.header("Email Details")
            st.json(result["email"])

            # Header analysis
            st.header("Header Analysis")
            st.json(result["headers"])

            # URL analysis
            st.header("URL Analysis")
            st.json(result["urls"])

            # Risk findings
            st.header("Risk Findings")
            st.json(result["risk"]["findings"])

            # Optional AI triage
            if include_ai:

                st.header("AI-Assisted Triage")

                if result["ai_triage_status"] == "completed":
                    st.json(result["ai_triage"])
                else:
                    st.warning(
                        "AI analysis failed. "
                        "Deterministic results are still available."
                    )

        except Exception as exc:
            st.error(f"Analysis failed: {exc}")

    else:
        st.warning("Please enter an email first.")

