
import hmac
import re
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from sqlalchemy import select
from sqlalchemy.orm import Session

from config.settings import settings
from database.orm_models import OTPChallenge, User
from services.auth_service import authenticate_user, hash_password


OTP_LENGTH = 6
OTP_EXPIRY_MINUTES = 10
RESEND_COOLDOWN_SECONDS = 60
MAX_OTP_ATTEMPTS = 5


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    """SQLite may return a naive datetime even for timezone-aware columns."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _generate_otp() -> str:
    return f"{secrets.randbelow(10 ** OTP_LENGTH):0{OTP_LENGTH}d}"


def _hash_otp(email: str, purpose: str, code: str) -> str:
    if not settings.otp_secret:
        raise RuntimeError("OTP_SECRET is not configured.")

    message = f"{email}:{purpose}:{code}".encode("utf-8")
    return hmac.new(
        settings.otp_secret.encode("utf-8"),
        message,
        "sha256",
    ).hexdigest()


def _send_otp_email(email: str, code: str, purpose: str) -> None:
    if not settings.smtp_sender or not settings.smtp_app_password:
        raise RuntimeError("SMTP email settings are not configured.")

    action = "create your account" if purpose == "signup" else "sign in"

    message = EmailMessage()
    message["Subject"] = "Your PhishGuard verification code"
    message["From"] = settings.smtp_sender
    message["To"] = email
    message.set_content(
        f"Your PhishGuard code is: {code}\n\n"
        f"Use this code to {action}.\n"
        f"It expires in {OTP_EXPIRY_MINUTES} minutes.\n"
        "If you did not request this code, you can ignore this email."
    )

    with smtplib.SMTP(settings.smtp_server, settings.smtp_port) as smtp:
        smtp.starttls()
        smtp.login(settings.smtp_sender, settings.smtp_app_password)
        smtp.send_message(message)


def _replace_challenge(
    session: Session,
    *,
    email: str,
    purpose: str,
    password_hash: str | None = None,
    user_id=None,
) -> OTPChallenge:
    existing = session.scalar(
        select(OTPChallenge).where(OTPChallenge.email == email)
    )

    if existing:
        session.delete(existing)
        session.flush()

    now = _now()
    code = _generate_otp()

    challenge = OTPChallenge(
        email=email,
        user_id=user_id,
        password_hash=password_hash,
        otp_hash=_hash_otp(email, purpose, code),
        purpose=purpose,
        expires_at=now + timedelta(minutes=OTP_EXPIRY_MINUTES),
        last_sent_at=now,
        attempts=0,
    )

    session.add(challenge)
    session.commit()

    try:
        _send_otp_email(email, code, purpose)
    except Exception:
        session.delete(challenge)
        session.commit()
        raise

    return challenge


def start_signup(
    session: Session,
    *,
    email: str,
    password: str,
) -> tuple[bool, str]:
    email = _normalize_email(email)

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return False, "Enter a valid email address."

    if len(password) < 10:
        return False, "Password must contain at least 10 characters."

    existing_user = session.scalar(
        select(User).where(User.email == email)
    )
    if existing_user:
        return False, "An account with this email already exists."

    try:
        password_hash = hash_password(password)
        _replace_challenge(
            session,
            email=email,
            purpose="signup",
            password_hash=password_hash,
        )
        return True, "Verification code sent to your email."
    except Exception:
        session.rollback()
        return False, "Could not send the verification email. Check your email settings."


def start_login(
    session: Session,
    *,
    email: str,
    password: str,
) -> tuple[bool, str]:
    email = _normalize_email(email)

    user = authenticate_user(
        session,
        email=email,
        password=password,
    )

    if user is None:
        return False, "Invalid email or password."

    try:
        _replace_challenge(
            session,
            email=email,
            purpose="login",
            user_id=user.id,
        )
        return True, "Verification code sent to your email."
    except Exception:
        session.rollback()
        return False, "Could not send the verification email. Check your email settings."


def resend_otp(
    session: Session,
    *,
    email: str,
    purpose: str,
) -> tuple[bool, str]:
    email = _normalize_email(email)

    challenge = session.scalar(
        select(OTPChallenge).where(
            OTPChallenge.email == email,
            OTPChallenge.purpose == purpose,
        )
    )

    if challenge is None:
        return False, "No active verification request. Please start again."

    if challenge.attempts >= MAX_OTP_ATTEMPTS:
        return False, "Too many incorrect attempts. Please start again."

    elapsed = (_now() - _as_utc(challenge.last_sent_at)).total_seconds()
    if elapsed < RESEND_COOLDOWN_SECONDS:
        remaining = RESEND_COOLDOWN_SECONDS - int(elapsed)
        return False, f"Please wait {remaining} seconds before requesting another code."

    code = _generate_otp()
    challenge.otp_hash = _hash_otp(email, purpose, code)
    challenge.expires_at = _now() + timedelta(minutes=OTP_EXPIRY_MINUTES)
    challenge.last_sent_at = _now()
    session.commit()

    try:
        _send_otp_email(email, code, purpose)
        return True, "A new verification code has been sent."
    except Exception:
        session.delete(challenge)
        session.commit()
        return False, "Could not send the verification email. Please start again."


def verify_otp(
    session: Session,
    *,
    email: str,
    purpose: str,
    code: str,
) -> tuple[User | None, str | None]:
    email = _normalize_email(email)
    code = code.strip()

    challenge = session.scalar(
        select(OTPChallenge).where(
            OTPChallenge.email == email,
            OTPChallenge.purpose == purpose,
        )
    )

    if challenge is None:
        return None, "No active verification request. Please start again."

    if challenge.attempts >= MAX_OTP_ATTEMPTS:
        session.delete(challenge)
        session.commit()
        return None, "Too many incorrect attempts. Please start again."

    if _now() >= _as_utc(challenge.expires_at):
        session.delete(challenge)
        session.commit()
        return None, "The code has expired. Please request a new one."

    if not re.fullmatch(r"\d{6}", code):
        challenge.attempts += 1
        session.commit()
        return None, "Invalid code."

    expected_hash = _hash_otp(email, purpose, code)

    if not hmac.compare_digest(challenge.otp_hash, expected_hash):
        challenge.attempts += 1
        session.commit()

        if challenge.attempts >= MAX_OTP_ATTEMPTS:
            session.delete(challenge)
            session.commit()
            return None, "Too many incorrect attempts. Please start again."

        remaining = MAX_OTP_ATTEMPTS - challenge.attempts
        return None, f"Incorrect code. {remaining} attempts remaining."

    if purpose == "signup":
        existing_user = session.scalar(
            select(User).where(User.email == email)
        )

        if existing_user:
            session.delete(challenge)
            session.commit()
            return None, "An account with this email already exists."

        user = User(
            email=email,
            password_hash=challenge.password_hash,
            role="analyst",
            is_active=True,
        )

    elif purpose == "login":
        user = session.get(User, challenge.user_id)

        if user is None or not user.is_active:
            session.delete(challenge)
            session.commit()
            return None, "This account is no longer available."

    else:
        return None, "Invalid verification request."

    session.delete(challenge)
    session.add(user)
    session.commit()
    session.refresh(user)

    return user, None
