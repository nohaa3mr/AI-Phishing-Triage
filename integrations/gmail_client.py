
import base64

from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from scripts.gmail_auth import authenticate_gmail


class GmailClient:
    """Read-only Gmail API client."""

    def __init__(self):
        credentials = authenticate_gmail()

        self.service = build(
            "gmail",
            "v1",
            credentials=credentials,
            cache_discovery=False
        )

    def list_emails(self, max_results=10, query="in:inbox"):
        """Return Gmail message IDs and thread IDs."""

        if (
            isinstance(max_results, bool)
            or not isinstance(max_results, int)
            or not 1 <= max_results <= 100
        ):
            raise ValueError(
                "max_results must be between 1 and 100."
            )

        if not isinstance(query, str):
            raise ValueError("Gmail query must be a string.")

        try:
            response = (
                self.service.users()
                .messages()
                .list(
                    userId="me",
                    maxResults=max_results,
                    q=query
                )
                .execute()
            )

            return response.get("messages", [])

        except HttpError as exc:
            raise RuntimeError(
                "Could not retrieve Gmail messages."
            ) from exc

    def get_email_metadata(self, message_id):
        """Retrieve basic email metadata without its body."""

        if not isinstance(message_id, str) or not message_id.strip():
            raise ValueError("A valid Gmail message ID is required.")

        try:
            message = (
                self.service.users()
                .messages()
                .get(
                    userId="me",
                    id=message_id,
                    format="metadata",
                    metadataHeaders=[
                        "From",
                        "To",
                        "Subject",
                        "Date"
                    ]
                )
                .execute()
            )

            headers = message.get(
                "payload", {}
            ).get("headers", [])

            header_map = {
                header.get("name", "").lower(): header.get("value", "")
                for header in headers
            }

            return {
                "id": message.get("id"),
                "thread_id": message.get("threadId"),
                "sender": header_map.get("from", "Unknown sender"),
                "subject": header_map.get("subject", "(No subject)"),
                "date": header_map.get("date", "Unknown date"),
                "snippet": message.get("snippet", "")
            }

        except HttpError as exc:
            raise RuntimeError(
                "Could not retrieve Gmail message metadata."
            ) from exc

    def list_email_metadata(self, max_results=10, query="in:inbox"):
        """Retrieve metadata for recent emails."""

        messages = self.list_emails(
            max_results=max_results,
            query=query
        )

        emails = []

        for message in messages:
            emails.append(
                self.get_email_metadata(message["id"])
            )

        return emails

    def get_email(self, message_id):
        """Retrieve one complete email in RFC 822 format."""

        if not isinstance(message_id, str) or not message_id.strip():
            raise ValueError("A valid Gmail message ID is required.")

        try:
            message = (
                self.service.users()
                .messages()
                .get(
                    userId="me",
                    id=message_id,
                    format="raw"
                )
                .execute()
            )

            encoded_email = message.get("raw")

            if not isinstance(encoded_email, str):
                raise RuntimeError(
                    "Gmail returned an email without raw content."
                )

            raw_email = base64.urlsafe_b64decode(
                encoded_email
            ).decode("utf-8", errors="replace")

            return {
                "id": message.get("id"),
                "thread_id": message.get("threadId"),
                "raw_email": raw_email
            }

        except HttpError as exc:
            raise RuntimeError(
                "Could not retrieve the requested Gmail message."
            ) from exc

    def get_latest_emails(self, max_results=10, query="in:inbox"):
        """Retrieve recent emails with their raw content."""

        messages = self.list_emails(
            max_results=max_results,
            query=query
        )

        emails = []

        for message in messages:
            emails.append(
                self.get_email(message["id"])
            )

        return emails
