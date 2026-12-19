from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application configuration loaded from environment variables."""

    
    openai_api_key: str = ""
    virustotal_api_key: str = ""


    app_name: str = "AI Phishing Triage System"
    debug: bool = False

    
    database_url: str

    openai_model: str = "gpt-4.1-mini"

    otp_secret: str = ""
    smtp_sender: str = ""
    smtp_app_password: str = ""
    smtp_server: str = "smtp.gmail.com"
    smtp_port: int = 587

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore"
    )

settings = Settings()
