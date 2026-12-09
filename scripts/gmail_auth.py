
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow


# --------------------------------------------------
# Configuration
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent

CREDENTIALS_FILE = BASE_DIR / "credentials.json"
TOKEN_FILE = BASE_DIR / "token.json"

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly"
]



def authenticate_gmail():
    """
    Authenticate the user with Google OAuth 2.0.

    Returns:
        Credentials: Valid Gmail API credentials.
    """

    if not CREDENTIALS_FILE.exists():
        raise FileNotFoundError(
            "credentials.json was not found in the project root."
        )

    credentials = None

    if TOKEN_FILE.exists():
        credentials = Credentials.from_authorized_user_file(
            str(TOKEN_FILE),
            SCOPES
        )

    # Refresh expired credentials when possible.
    if credentials and credentials.expired and credentials.refresh_token:
        try:
            credentials.refresh(Request())

        except Exception as exc:
            raise RuntimeError(
                "Could not refresh Gmail authentication. "
                "Check your Google OAuth configuration."
            ) from exc

    # Start OAuth flow if no valid credentials exist.
    if not credentials or not credentials.valid:

        flow = InstalledAppFlow.from_client_secrets_file(
            str(CREDENTIALS_FILE),
            SCOPES
        )

        credentials = flow.run_local_server(
            port=0,
            open_browser=True,
            access_type="offline",
            prompt="consent"
        )

    # Save credentials securely for future runs.
    TOKEN_FILE.write_text(credentials.to_json(), encoding="utf-8")
    TOKEN_FILE.chmod(0o600)

    return credentials


if __name__ == "__main__":

    try:
        creds = authenticate_gmail()

        print("\nGmail authentication successful!")
        print("OAuth credentials are ready.")
        print("Token saved successfully.")

    except FileNotFoundError as exc:
        print(f"\nConfiguration error: {exc}")

    except Exception as exc:
        print(f"\nAuthentication failed: {exc}")
