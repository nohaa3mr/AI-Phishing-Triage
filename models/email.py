
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class EmailData(BaseModel):
    """Validated representation of an email."""

    model_config = ConfigDict(str_strip_whitespace=True)

    sender: Optional[str] = None
    recipient: Optional[str] = None
    subject: Optional[str] = None
    date: Optional[str] = None
    message_id: Optional[str] = None

    body: str = ""
    content_type: str = "unknown"
