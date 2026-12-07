
import streamlit as st

st.set_page_config(
    page_title="AI Phishing Triage",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ AI Phishing Triage System")

st.subheader("SOC Email Investigation Dashboard")

st.info(
    "Welcome! Your AI-powered phishing "
    "investigation platform is being built."
)

st.metric("Emails Analyzed", 0)
st.metric("Phishing Detected", 0)
st.metric("High Risk Emails", 0)

st.divider()

st.header("Email Investigation")

email_input = st.text_area(
    "Paste suspicious email content:",
    height=200,
    placeholder="Paste email content here..."
)

if st.button("Analyze Email"):
    if email_input.strip():
        st.success("Email received! Analysis engine will be implemented next.")
    else:
        st.warning("Please enter an email first.")
