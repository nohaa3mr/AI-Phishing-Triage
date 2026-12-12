
import streamlit as st

from core.analyzer import PhishingAnalyzer
from integrations.gmail_client import GmailClient
from sqlalchemy import select
from database.connection import SessionLocal
from database.orm_models import AnalysisRun, IOCRecord, IOCEnrichmentRecord
from services.auth_service import authenticate_user
from services.persistence_service import save_analyzer_report
from services.ioc_enrichment_service import enrich_analysis_iocs


st.set_page_config(
    page_title="AI-powered Phishing Email Security",
    layout="wide",
    initial_sidebar_state="expanded",
)


st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif;
        color: #1e293b !important;
    }

    .stApp {
        background: #f3f6fb;
    }

    /* Center the main page and limit its width */
    [data-testid="stMainBlockContainer"] {
        max-width: 1150px;
        margin: auto;
        padding-top: 2rem;
        padding-bottom: 3rem;
    }

    /* Main text colors */
    [data-testid="stMain"] p,
    [data-testid="stMain"] li,
    [data-testid="stMain"] label,
    [data-testid="stMain"] .stMarkdown {
        color: #26364b !important;
    }

    h1, h2, h3, h4 {
        color: #14243b !important;
        font-weight: 700 !important;
        text-align: center;
    }

    /* Main title */
    .main-title {
        color: #14243b !important;
        font-size: 30px;
        font-weight: 800;
        text-align: center;
        margin-bottom: 8px;
    }

    .subtitle {
        color: #526176 !important;
        font-size: 14px;
        text-align: center;
        margin-bottom: 24px;
    }

    /* Hero section */
    .hero-card {
        background: linear-gradient(120deg, #142b49, #285783);
        border-radius: 14px;
        padding: 28px;
        margin: 15px auto 25px;
        text-align: center;
    }

    .hero-card h2 {
        color: #ffffff !important;
        font-size: 22px !important;
        margin-bottom: 10px;
    }

    .hero-card p {
        color: #f0f5fc !important;
        font-size: 14px;
        line-height: 1.7;
    }

    /* Metric cards */
    div[data-testid="stMetric"] {
        background: #ffffff;
        border: 1px solid #dce3ed;
        border-radius: 12px;
        padding: 18px;
        text-align: center;
        box-shadow: 0 2px 8px rgba(20, 36, 59, 0.04);
    }

    [data-testid="stMetricLabel"] {
        color: #526176 !important;
        justify-content: center;
    }

    [data-testid="stMetricValue"] {
        color: #14243b !important;
        font-size: 26px !important;
        font-weight: 800 !important;
        justify-content: center;
    }

    /* Sidebar */
    [data-testid="stSidebar"] {
        background: #142238;
    }

    [data-testid="stSidebar"] * {
        color: #f1f5fb !important;
    }

    [data-testid="stSidebar"] h2,
    [data-testid="stSidebar"] h3 {
        text-align: left;
    }

    [data-testid="stSidebar"] [data-testid="stAlert"] {
        background: #e8f0fa !important;
    }

    [data-testid="stSidebar"] [data-testid="stAlert"] * {
        color: #1e3552 !important;
    }

    /* Inputs */
    input, textarea {
        color: #1e293b !important;
        background: #ffffff !important;
        font-size: 14px !important;
    }

    [data-baseweb="select"] * {
        color: #1e293b !important;
    }

    [data-testid="stTextInput"] label,
    [data-testid="stSelectbox"] label,
    [data-testid="stTextArea"] label {
        color: #34445a !important;
        font-weight: 600 !important;
    }

    /* Buttons */
    .stButton > button {
        border-radius: 9px;
        min-height: 42px;
        font-weight: 700;
        font-size: 14px;
    }

    /* Tabs */
    button[data-baseweb="tab"] {
        color: #34445a !important;
        font-weight: 700;
        font-size: 13px;
    }

    /* Expanders */
    [data-testid="stExpander"] {
        background: #ffffff;
        border: 1px solid #dce3ed;
        border-radius: 10px;
    }

    [data-testid="stExpander"] summary {
        color: #1e293b !important;
        font-weight: 600;
    }

    /* Alerts */
    [data-testid="stAlert"] {
        border-radius: 9px;
    }

    /* Captions */
    [data-testid="stCaptionContainer"] {
        color: #64748b !important;
    }

    [data-testid="stCaptionContainer"] * {
        color: #64748b !important;
    }

    hr {
        border-color: #dce3ed;
        margin: 22px 0;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

DEFAULTS = {
    "gmail_emails": [],
    "analysis_result": None,
    "analysis_source": None,
    "analysis_options": None,
    "gmail_connected": False,
    "authenticated_user_id": None,
    "authenticated_user_email": None,
    "authenticated_user_role": None,
    "investigation_id": None,
}

for key, value in DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = value


# ==================================================
# AUTHENTICATION
# ==================================================

def render_login():
    st.title("PhishGuard Login")
    st.caption("Sign in to access the investigation workspace.")

    with st.form("login_form"):
        email = st.text_input("Email")
        password = st.text_input("Password", type="password")

        submitted = st.form_submit_button(
            "Sign in",
            type="primary",
            use_container_width=True,
        )

    if submitted:
        try:
            with SessionLocal() as db:
                user = authenticate_user(
                    db,
                    email=email,
                    password=password,
                )

                if user:
                    st.session_state.authenticated_user_id = user.id
                    st.session_state.authenticated_user_email = user.email
                    st.session_state.authenticated_user_role = user.role

                    st.rerun()
                else:
                    st.error("Invalid email or password.")

        except Exception:
            st.error("Login failed. Check the database connection.")


if not st.session_state.authenticated_user_id:
    render_login()
    st.stop()


def analyze_email(raw_email, source, include_ai, include_virustotal):
    """Analyze an email, save it, then enrich persisted IOCs when enabled."""

    user_id = st.session_state.authenticated_user_id
    if user_id is None:
        st.error("Please sign in before starting an investigation.")
        return

    try:
        with st.spinner("Analyzing email security..."):
            result = PhishingAnalyzer.analyze(
                raw_email,
                include_ai=include_ai,
                include_virustotal=include_virustotal,
            )

        # Persist the report first. A VirusTotal failure must not undo this save.
        with SessionLocal() as db:
            investigation_id = save_analyzer_report(
                db,
                user_id=user_id,
                report=result,
            )

        st.session_state.analysis_result = result
        st.session_state.analysis_source = source
        st.session_state.investigation_id = investigation_id
        st.session_state.analysis_options = {
            "include_ai": include_ai,
            "include_virustotal": include_virustotal,
        }

        st.success("Investigation analyzed and saved successfully.")

        if include_virustotal:
            try:
                with st.spinner("Enriching saved indicators with VirusTotal..."):
                    with SessionLocal() as db:
                        analysis_run_id = db.scalar(
                            select(AnalysisRun.id)
                            .where(AnalysisRun.investigation_id == investigation_id)
                            .order_by(AnalysisRun.created_at.desc())
                        )

                        if analysis_run_id is None:
                            st.warning(
                                "The investigation was saved, but its analysis run "
                                "could not be located for IOC enrichment."
                            )
                        else:
                            enrichment_records = enrich_analysis_iocs(
                                db,
                                analysis_run_id,
                            )
                            st.success(
                                f"IOC enrichment finished: {len(enrichment_records)} "
                                "indicator result(s) saved."
                            )
            except Exception as exc:
                st.warning(
                    "The investigation was saved, but VirusTotal enrichment failed. "
                    "You can still review the analysis."
                )
                # Keep technical details in the terminal, not in the user interface.
                print(f"IOC enrichment error: {exc}")

    except Exception as exc:
        st.error(
            "Analysis or database persistence failed. "
            "Check the terminal logs for the technical error."
        )
        print(f"Analysis/persistence error: {exc}")

def risk_color(level):
    colors = {
        "Low": "#16a36a",
        "Medium": "#d99a18",
        "High": "#e47732",
        "Critical": "#d94343",
    }
    return colors.get(level, "#718096")


def render_ai_report(ai_result):
    """Display AI results in a readable format."""

    if not ai_result:
        st.info("No AI assessment is available.")
        return

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Threat category",
            ai_result.get("threat_category", "Unknown").replace("_", " ").title(),
        )

    with col2:
        st.metric(
            "Confidence",
            ai_result.get("confidence", "Unknown").title(),
        )

    st.markdown("**AI Summary**")
    st.write(ai_result.get("summary", "No summary available."))

    st.markdown("**Suspicious indicators**")

    indicators = ai_result.get("suspicious_indicators", [])

    if indicators:
        for item in indicators:
            st.warning(item)
    else:
        st.success("No suspicious indicators reported by AI.")

    st.markdown("**Recommended analyst actions**")

    for item in ai_result.get("recommended_actions", []):
        st.write(f"• {item}")

    limitations = ai_result.get("limitations", [])

    if limitations:
        with st.expander("AI limitations and investigation gaps"):
            for item in limitations:
                st.write(f"• {item}")



with st.sidebar:

    st.markdown("##  PhishGuard")

    st.caption("AI-powered email security investigation")

    st.markdown("### Signed in")
    st.write(st.session_state.authenticated_user_email or "Unknown user")
    st.caption(f"Role: {st.session_state.authenticated_user_role or 'Unknown'}")

    if st.button("Logout", use_container_width=True):
        for key in (
            "authenticated_user_id",
            "authenticated_user_email",
            "authenticated_user_role",
            "analysis_result",
            "analysis_source",
            "analysis_options",
            "investigation_id",
        ):
            st.session_state[key] = None
        st.session_state.gmail_emails = []
        st.session_state.gmail_connected = False
        st.rerun()

    st.divider()

    st.markdown("### Analysis settings")

    include_ai = st.toggle(
        "AI-assisted triage",
        value=False,
        help="Send limited investigation data to OpenAI.",
    )

    include_virustotal = st.toggle(
        "VirusTotal intelligence",
        value=False,
        help="Look up eligible URLs against existing VirusTotal reports.",
    )

    st.divider()

    st.markdown("### Connections")

    if st.session_state.gmail_connected:
        st.success("Gmail connected")
    else:
        st.info("Gmail not connected yet")

    st.caption("Gmail uses read-only access.")

    st.divider()

    st.caption("PhishGuard · Email Security")
    st.caption("Human-reviewed security analysis")



st.markdown(
    '<div class="main-title">Security Investigation Center</div>',
    unsafe_allow_html=True,
)

st.markdown(
    '<div class="subtitle">'
    'Investigate suspicious emails, review security evidence, '
    'and make informed decisions.'
    '</div>',
    unsafe_allow_html=True,
)



st.markdown(
    """
    <div class="hero-card">
        <h2>Welcome to your investigation workspace</h2>
        <p>
            Analyze emails using deterministic security checks,
            AI-assisted triage, and external threat intelligence.
            Every result remains available for human review.
        </p>
    </div>
    """,
    unsafe_allow_html=True,
)



result = st.session_state.analysis_result

if result:
    risk_data = result.get("risk", {})
    current_score = risk_data.get("score", 0)
    current_level = risk_data.get("risk_level", "Unknown")
    total_analyzed = 1
    high_risk = int(current_level in ("High", "Critical"))
    phishing_detected = int(
        (result.get("ai_triage") or {}).get("threat_category") == "phishing"
    )
else:
    current_score = 0
    current_level = "No analysis yet"
    total_analyzed = 0
    high_risk = 0
    phishing_detected = 0

st.markdown("### Investigation overview")

metric1, metric2, metric3 = st.columns(3)

metric1.metric(
    "Latest risk score",
    f"{current_score}/100" if result else "—",
)

metric2.metric(
    "Latest risk level",
    current_level,
)

metric3.metric(
    "Current report",
    "Available" if result else "Not started",
)

st.caption(
    "These are latest-investigation indicators, not historical totals. "
    "Investigation history will be added with database integration."
)

st.divider()



gmail_tab, manual_tab, report_tab = st.tabs(
    [
        "Gmail Investigation",
        "Manual Analysis",
        "Investigation Report",
    ]
)



with gmail_tab:

    st.markdown("### Gmail inbox")
    st.caption("Retrieve messages and select one for investigation.")

    gmail_col1, gmail_col2 = st.columns([1, 2])

    with gmail_col1:
        max_emails = st.selectbox(
            "Messages to retrieve",
            [5, 10, 20, 50],
            index=1,
        )

    with gmail_col2:
        gmail_query = st.text_input(
            "Gmail search query",
            value="in:inbox",
            help="Examples: in:inbox, is:unread, from:example@gmail.com",
        )

    if st.button(
        "↻ Connect / Refresh inbox",
        type="primary",
        use_container_width=True,
    ):

        try:
            with st.spinner("Retrieving Gmail messages..."):

                gmail_client = GmailClient()

                emails = gmail_client.list_email_metadata(
                    max_results=max_emails,
                    query=gmail_query,
                )

                st.session_state.gmail_emails = emails
                st.session_state.gmail_connected = True

            st.success(f"{len(emails)} messages retrieved.")

        except Exception:
            st.error(
                "Gmail connection failed. Check OAuth credentials "
                "and the terminal logs."
            )

    emails = st.session_state.gmail_emails

    if emails:

        st.divider()

        st.markdown("### Available messages")

        search_text = st.text_input(
            "Search retrieved messages",
            placeholder="Search by sender or subject...",
            key="gmail_local_search",
        )

        filtered_emails = [
            email for email in emails
            if search_text.lower() in (
                str(email.get("subject", ""))
                + " "
                + str(email.get("sender", ""))
            ).lower()
        ]

        st.caption(
            f"Showing {len(filtered_emails)} of {len(emails)} retrieved messages."
        )

        if filtered_emails:

            email_lookup = {
                email["id"]: email
                for email in filtered_emails
            }

            email_ids = list(email_lookup.keys())

            selected_email_id = st.selectbox(
                "Select an email",
                options=email_ids,
                format_func=lambda email_id: (
                    f"{email_lookup[email_id].get('subject', 'No subject')} "
                    f"— {email_lookup[email_id].get('sender', 'Unknown sender')}"
                ),
                key="selected_gmail_email",
            )

            selected_email = email_lookup[selected_email_id]

            with st.container(border=True):

                st.markdown("#### Selected message")

                st.write("**Subject**")
                st.write(selected_email.get("subject", "No subject"))

                st.write("**Sender**")
                st.write(selected_email.get("sender", "Unknown"))

                st.write("**Date**")
                st.write(selected_email.get("date", "Unknown"))

                with st.expander("Email preview"):
                    st.write(selected_email.get("snippet", "No preview available."))

            if st.button(
                "Analyze selected email",
                type="primary",
                use_container_width=True,
            ):

                try:
                    with st.spinner("Retrieving email content..."):

                        gmail_client = GmailClient()

                        message = gmail_client.get_email(
                            selected_email_id
                        )

                    analyze_email(
                        message["raw_email"],
                        source="Gmail",
                        include_ai=include_ai,
                        include_virustotal=include_virustotal,
                    )

                except Exception:
                    st.error(
                        "Could not retrieve the selected email. "
                        "Check Gmail credentials and terminal logs."
                    )

        else:
            st.info("No messages match your local search.")

    else:
        st.info(
            "Your inbox is empty here. Connect to Gmail "
            "to retrieve messages for investigation."
        )


# ==================================================
# MANUAL ANALYSIS
# ==================================================

with manual_tab:

    st.markdown("### Analyze a raw email")
    st.caption(
        "Paste the complete raw email, including its headers, "
        "for a more useful investigation."
    )

    manual_email = st.text_area(
        "Raw email content",
        height=280,
        placeholder=(
            "From: sender@example.com\n"
            "To: recipient@example.com\n"
            "Subject: Example email\n"
            "Message-ID: <example@example.com>\n\n"
            "Paste the email body here..."
        ),
        key="manual_email_input",
    )

    if st.button(
        "Analyze email",
        type="primary",
        use_container_width=True,
    ):

        if manual_email.strip():

            analyze_email(
                manual_email,
                source="Manual",
                include_ai=include_ai,
                include_virustotal=include_virustotal,
            )

        else:
            st.warning("Please paste an email before starting analysis.")


# ==================================================
# INVESTIGATION REPORT
# ==================================================

with report_tab:

    st.markdown("### Investigation report")

    result = st.session_state.analysis_result

    if not result:

        st.info(
            "No investigation report is available yet. "
            "Analyze an email using Gmail or manual analysis."
        )

    else:

        risk = result.get("risk", {})
        score = risk.get("score", 0)
        level = risk.get("risk_level", "Unknown")
        color = risk_color(level)

        st.caption(
            f"Source: {st.session_state.analysis_source or 'Unknown'}"
        )

        st.markdown("#### Risk assessment")

        score_col, level_col = st.columns(2)

        score_col.metric("Risk score", f"{score}/100")
        level_col.metric("Risk level", level)

        st.progress(
            max(0, min(100, int(score))) / 100,
            text=f"Risk score: {score} / 100",
        )

        st.markdown(
            f"""
            <div style="
                background: white;
                border-left: 5px solid {color};
                border-radius: 10px;
                padding: 14px 18px;
                margin: 12px 0 20px 0;
            ">
                <span style="color:#718096;font-size:0.85rem;">
                    DETERMINISTIC ASSESSMENT
                </span>
                <div style="color:{color};font-size:1.2rem;font-weight:800;">
                    {level}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        report_options = st.session_state.analysis_options or {}

        # Persisted IOC enrichment results (separate from the analyzer's URL summary).
        st.markdown("#### Persisted IOC threat intelligence")
        investigation_id = st.session_state.investigation_id

        if investigation_id:
            try:
                with SessionLocal() as db:
                    analysis_run_id = db.scalar(
                        select(AnalysisRun.id)
                        .where(AnalysisRun.investigation_id == investigation_id)
                        .order_by(AnalysisRun.created_at.desc())
                    )

                    persisted_rows = []
                    if analysis_run_id is not None:
                        rows = db.execute(
                            select(
                                IOCRecord.ioc_type,
                                IOCRecord.value,
                                IOCEnrichmentRecord.provider,
                                IOCEnrichmentRecord.status,
                                IOCEnrichmentRecord.malicious,
                                IOCEnrichmentRecord.suspicious,
                                IOCEnrichmentRecord.harmless,
                                IOCEnrichmentRecord.undetected,
                                IOCEnrichmentRecord.reputation,
                                IOCEnrichmentRecord.permalink,
                                IOCEnrichmentRecord.message,
                            )
                            .join(
                                IOCEnrichmentRecord,
                                IOCEnrichmentRecord.ioc_record_id == IOCRecord.id,
                            )
                            .where(IOCRecord.analysis_run_id == analysis_run_id)
                            .order_by(IOCRecord.created_at, IOCEnrichmentRecord.checked_at)
                        ).all()
                        persisted_rows = [dict(row._mapping) for row in rows]

                if not persisted_rows:
                    st.info(
                        "No persisted IOC enrichment results are available for this investigation."
                    )
                else:
                    for index, item in enumerate(persisted_rows, start=1):
                        label = (
                            f"{item['ioc_type'].upper()} — {item['value']} "
                            f"({item['status']})"
                        )
                        with st.expander(label):
                            st.write("**Provider:**", item["provider"])
                            st.write("**Status:**", item["status"])

                            if item["status"] == "completed":
                                c1, c2, c3, c4 = st.columns(4)
                                c1.metric("Malicious", item["malicious"] or 0)
                                c2.metric("Suspicious", item["suspicious"] or 0)
                                c3.metric("Harmless", item["harmless"] or 0)
                                c4.metric("Undetected", item["undetected"] or 0)
                                st.write("**Reputation:**", item["reputation"])

                                if item["permalink"]:
                                    st.markdown(
                                        f"[Open VirusTotal report]({item['permalink']})"
                                    )
                            elif item["message"]:
                                st.info(item["message"])
            except Exception as exc:
                st.warning("Could not load persisted IOC enrichment results.")
                print(f"IOC report loading error: {exc}")
        else:
            st.info("This report does not have a saved investigation ID.")

        st.divider()

        # AI report
        if report_options.get("include_ai"):

            st.markdown("#### AI-assisted triage")

            if result.get("ai_triage_status") == "completed":
                render_ai_report(result.get("ai_triage"))
            else:
                st.warning(
                    "AI assessment was unavailable. "
                    "The deterministic assessment remains available."
                )

            st.divider()

        # VirusTotal report
        if report_options.get("include_virustotal"):

            st.markdown("#### VirusTotal intelligence")

            vt_analysis = result.get("virustotal", {})
            vt_results = vt_analysis.get("results", [])

            if not vt_results:
                st.info("No eligible URLs were available for lookup.")

            for index, item in enumerate(vt_results):

                with st.expander(
                    f"URL result {index + 1} — {item.get('status', 'Unknown')}"
                ):

                    st.write("**URL:**", item.get("url", "Unknown"))
                    st.write("**Status:**", item.get("status", "Unknown"))

                    if item.get("status") == "completed":

                        c1, c2, c3, c4 = st.columns(4)

                        c1.metric("Malicious", item.get("malicious", 0))
                        c2.metric("Suspicious", item.get("suspicious", 0))
                        c3.metric("Harmless", item.get("harmless", 0))
                        c4.metric("Undetected", item.get("undetected", 0))

                        st.write(
                            "**Reputation:**",
                            item.get("reputation", 0),
                        )

                        if item.get("permalink"):
                            st.markdown(
                                f"[Open VirusTotal report]({item['permalink']})"
                            )

                    else:
                        st.info(
                            item.get(
                                "message",
                                "No additional information available.",
                            )
                        )

            st.divider()

        # Technical evidence
        st.markdown("#### Technical investigation evidence")

        with st.expander("Email details"):
            st.json(result.get("email", {}))

        with st.expander("Header analysis"):
            st.json(result.get("headers", {}))

        with st.expander("URL analysis"):
            st.json(result.get("urls", {}))

        with st.expander("Risk findings", expanded=True):
            findings = risk.get("findings", [])

            if findings:
                for finding in findings:
                    st.write(f"• {finding}")
            else:
                st.success("No deterministic risk findings were recorded.")

        st.caption(
            "AI assessments are advisory. Final decisions should be "
            "made by a human analyst using the available evidence."
        )