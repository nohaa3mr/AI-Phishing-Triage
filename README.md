# AI Phishing Triage System

An email security analysis platform designed to identify, investigate, and classify potentially malicious emails. The system combines traditional email security checks, threat intelligence, and language-model-assisted analysis to support phishing investigation.

## Overview

The AI Phishing Triage System is designed to help security analysts investigate suspicious emails through a centralized interface.

It processes email messages, extracts relevant information, analyzes email headers and embedded URLs, checks available threat intelligence sources, and produces a structured assessment of the potential risk.

The application uses deterministic security checks alongside an AI-based analysis layer. The AI component provides additional context and explanations, while the final risk assessment is designed to consider technical indicators rather than relying exclusively on the language model.

The project is being developed in Python, with Streamlit for the user interface, Gmail API for email retrieval, OpenAI API for language-model-assisted analysis, VirusTotal for threat intelligence, and SQLite for storing investigation results.

## Key Features

The planned system includes the following capabilities:

- **Email ingestion:** Retrieve selected email messages through the Gmail API.
- **Email parsing:** Extract sender information, recipients, subject, timestamps, message identifiers, headers, and message content.
- **Header analysis:** Inspect authentication results and relevant email security headers, including SPF, DKIM, and DMARC.
- **URL analysis:** Extract URLs from email content and inspect their characteristics without directly opening suspicious links.
- **Threat intelligence:** Query VirusTotal for available information about suspicious URLs and domains.
- **Indicator extraction:** Identify relevant indicators of compromise (IOCs), including domains, URLs, IP addresses, and email addresses.
- **AI-assisted triage:** Use the OpenAI API to interpret collected evidence and generate structured investigation results.
- **Risk assessment:** Combine technical findings into a risk classification with supporting indicators.
- **Investigation history:** Store analysis results in SQLite for later review.
- **Analyst dashboard:** Present investigation results and relevant security findings through a Streamlit interface.

Feature availability depends on the current implementation stage. Some components are still under development.

## Architecture and Workflow

The application follows a modular architecture that separates email ingestion, security analysis, AI processing, risk assessment, and presentation.

### Processing Workflow

1. **Email ingestion**

   The Gmail integration retrieves messages selected for investigation. The initial implementation uses Gmail's read-only API scope.

2. **Email parsing**

   The parser processes the raw email structure and extracts message headers, metadata, and readable content. Attachments are handled separately from the message body.

3. **Security analysis**

   The analysis modules inspect different parts of the message:

   - Header authentication information.
   - Sender and domain characteristics.
   - Embedded URLs.
   - Attachment metadata.
   - Potential indicators of compromise.

4. **Threat intelligence lookup**

   Extracted indicators can be checked against VirusTotal to obtain available reputation and detection information.

5. **AI-assisted analysis**

   Relevant findings are passed to the OpenAI API for contextual analysis. The model is expected to return structured results explaining suspicious characteristics and possible attack techniques.

6. **Risk assessment**

   A separate risk engine evaluates the available technical findings and generates a risk classification. The AI response is not treated as the sole source of truth.

7. **Result storage and presentation**

   Investigation results are stored in SQLite and presented through the Streamlit dashboard for analyst review.

### Architectural Principles

- Modular components with clearly defined responsibilities.
- Separation between deterministic security checks and AI-generated analysis.
- Structured data models for analysis results.
- Human review before taking action on suspicious emails.
- Read-only Gmail access during initial development.
- Protection of API credentials and email data.
- Safe handling of untrusted email content and embedded URLs.

## Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| User interface | Streamlit |
| Email integration | Gmail API |
| AI analysis | OpenAI API |
| Threat intelligence | VirusTotal API |
| Data validation | Pydantic |
| Database | SQLite |
| Database integration | SQLAlchemy |
| URL and domain processing | tldextract |
| DNS queries | dnspython |
| Testing | pytest |
| Authentication | OAuth 2.0 |

## Project Structure

```text
ai-phishing-triage/
│
├── streamlit_app.py
├── requirements.txt
├── .env
├── .gitignore
│
├── config/
│   └── settings.py
│
├── app_pages/
│
├── integrations/
│   ├── gmail_client.py
│   ├── openai_client.py
│   └── virustotal_client.py
│
├── core/
│   ├── email_parser.py
│   ├── header_analyzer.py
│   ├── url_analyzer.py
│   ├── attachment_analyzer.py
│   ├── ioc_extractor.py
│   ├── ai_triage.py
│   └── risk_engine.py
│
├── models/
│
├── database/
│
├── services/
│
├── scripts/
│   └── gmail_auth.py
│
├── data/
│
└── tests/
```

### Main Modules

| Module | Responsibility |
|---|---|
| `streamlit_app.py` | Application entry point and dashboard |
| `gmail_client.py` | Gmail API communication |
| `gmail_auth.py` | Google OAuth 2.0 authentication |
| `email_parser.py` | Email parsing and metadata extraction |
| `header_analyzer.py` | Email authentication and header inspection |
| `url_analyzer.py` | URL extraction and analysis |
| `attachment_analyzer.py` | Attachment metadata and security checks |
| `ioc_extractor.py` | Extraction of indicators of compromise |
| `virustotal_client.py` | Threat intelligence integration |
| `openai_client.py` | OpenAI API communication |
| `ai_triage.py` | AI-assisted email investigation |
| `risk_engine.py` | Risk calculation and classification |
| `models/` | Data models and validation schemas |
| `database/` | Database configuration and persistence |
| `tests/` | Automated tests |

## Requirements

Before setting up the project, make sure the following are available:

- Python 3.12 recommended.
- Git.
- pip.
- A Google Cloud project with Gmail API enabled.
- A Google OAuth 2.0 Desktop application credential.
- An OpenAI API key.
- A VirusTotal API key.

Python 3.14 may work with compatible dependency versions, but Python 3.12 is the recommended development environment.

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/nohaa3mr/AI-Phishing-Triage.git
cd AI-Phishing-Triage
```

### 2. Create a Virtual Environment

```bash
python3.12 -m venv venv
source venv/bin/activate
```

On Windows:

```powershell
python -m venv venv
venv\Scripts\activate
```

### 3. Install Dependencies

Upgrade pip:

```bash
python -m pip install --upgrade pip
```

Install the project requirements:

```bash
python -m pip install -r requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file in the project root:

```env
OPENAI_API_KEY=your_openai_api_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key
```

Add additional configuration variables as required by the application settings.

Never commit API keys or other credentials to the repository.

### 5. Configure Gmail API

To enable Gmail integration:

1. Open the [Google Cloud Console](https://console.cloud.google.com/).
2. Create or select a Google Cloud project.
3. Enable the Gmail API.
4. Configure the OAuth consent screen.
5. Create an OAuth Client ID.
6. Select **Desktop application** as the application type.
7. Download the OAuth credentials file.
8. Save it as `credentials.json` in the project root.

The application uses the following initial Gmail scope:

```text
https://www.googleapis.com/auth/gmail.readonly
```

This scope allows the application to retrieve email messages without modifying or deleting them.

The initial authentication flow generates a `token.json` file after successful authorization.

Both `credentials.json` and `token.json` must remain private and must not be committed to Git.

### 6. Run the Application

Start the Streamlit application:

```bash
python -m streamlit run streamlit_app.py
```

The application will be available locally, normally at:

```text
http://localhost:8501
```

## Testing

The project uses pytest for automated testing.

### Run All Tests

From the project root:

```bash
python -m pytest -v
```

### Run a Specific Test Module

For example, to test the email parser:

```bash
python -m pytest tests/test_email_parser.py -v
```

### Run Tests with Coverage

If pytest-cov is installed:

```bash
python -m pytest --cov=core --cov=integrations --cov-report=term-missing
```

### Testing Guidelines

Tests should cover:

- Valid and malformed email messages.
- Missing or incomplete email headers.
- Plain-text and HTML message bodies.
- URL extraction and normalization.
- Suspicious sender and domain characteristics.
- Header authentication results.
- Invalid or unexpected API responses.
- AI response validation.
- Risk classification logic.
- Database operations and persistence.

External API integrations should be tested using mocked responses where possible. Automated tests should not depend on live Gmail, OpenAI, or VirusTotal requests.

## Security Considerations

Email messages are untrusted input. Their content may contain malicious links, misleading instructions, or prompt-injection attempts.

The application is designed with the following security considerations:

- Suspicious URLs should not be opened directly during analysis.
- URL inspection must account for SSRF risks and unsafe redirects.
- Email content must be treated as untrusted input when passed to an AI model.
- Sensitive email content should be minimized before external processing.
- API credentials and OAuth tokens must never be included in logs or source control.
- Attachments must not be executed during analysis.
- AI-generated findings should be validated and compared with technical evidence.
- No automatic email deletion or blocking should occur without explicit analyst approval.

## Development Status

The project is under active development.

The initial repository structure and Streamlit dashboard provide the foundation for the system. Email ingestion, security analysis, threat intelligence integration, AI-assisted triage, database persistence, and automated testing are being developed as separate components.

The repository should not be considered a production-ready email security product until these components have been implemented, integrated, and tested.

## Contributing

Contributions and suggestions are welcome.

For development:

1. Fork the repository.
2. Create a feature branch.
3. Implement the required functionality.
4. Add or update automated tests.
5. Verify that the test suite passes.
6. Submit a pull request describing the changes.

Use descriptive commit messages and keep individual modules focused on their intended responsibilities.

## License

No license has been specified yet. All rights are reserved unless a license is added to this repository.
