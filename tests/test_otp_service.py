
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.base import Base
from database.orm_models import User, OTPChallenge
from services.auth_service import hash_password
from services import otp_service
from config.settings import settings


@pytest.fixture
def session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine)

    with SessionLocal() as db:
        yield db

    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def active_user(session):
    user = User(
        email="analyst@example.com",
        password_hash=hash_password("StrongPassword123!"),
        role="analyst",
        is_active=True,
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


@pytest.fixture
def mock_email(monkeypatch):
    sent_codes = []

    monkeypatch.setattr(settings, "otp_secret", "test-secret-for-otp")
    monkeypatch.setattr(
        otp_service,
        "_send_otp_email",
        lambda email, code, purpose: sent_codes.append(
            {"email": email, "code": code, "purpose": purpose}
        ),
    )

    return sent_codes


def test_signup_sends_otp(session, mock_email):
    success, message = otp_service.start_signup(
        session,
        email="new@example.com",
        password="StrongPassword123!",
    )

    assert success
    assert len(mock_email) == 1
    assert mock_email[0]["email"] == "new@example.com"
    assert mock_email[0]["purpose"] == "signup"

    challenge = session.scalar(
        select(OTPChallenge).where(
            OTPChallenge.email == "new@example.com"
        )
    )
    assert challenge is not None
    assert challenge.otp_hash != mock_email[0]["code"]


def test_signup_rejects_existing_email(session, active_user, mock_email):
    success, message = otp_service.start_signup(
        session,
        email="analyst@example.com",
        password="StrongPassword123!",
    )

    assert not success
    assert len(mock_email) == 0


def test_signup_rejects_short_password(session, mock_email):
    success, message = otp_service.start_signup(
        session,
        email="new@example.com",
        password="short",
    )

    assert not success
    assert len(mock_email) == 0


def test_successful_signup_verification(session, mock_email):
    otp_service.start_signup(
        session,
        email="new@example.com",
        password="StrongPassword123!",
    )

    code = mock_email[0]["code"]

    user, error = otp_service.verify_otp(
        session,
        email="new@example.com",
        purpose="signup",
        code=code,
    )

    assert error is None
    assert user is not None
    assert user.email == "new@example.com"
    assert user.is_active

    challenge = session.scalar(
        select(OTPChallenge).where(
            OTPChallenge.email == "new@example.com"
        )
    )
    assert challenge is None


def test_successful_login_verification(session, active_user, mock_email):
    success, message = otp_service.start_login(
        session,
        email="analyst@example.com",
        password="StrongPassword123!",
    )

    assert success
    assert len(mock_email) == 1

    user, error = otp_service.verify_otp(
        session,
        email="analyst@example.com",
        purpose="login",
        code=mock_email[0]["code"],
    )

    assert error is None
    assert user is not None
    assert user.id == active_user.id


def test_wrong_otp_increments_attempts(session, mock_email):
    otp_service.start_signup(
        session,
        email="new@example.com",
        password="StrongPassword123!",
    )

    user, error = otp_service.verify_otp(
        session,
        email="new@example.com",
        purpose="signup",
        code="000000",
    )

    assert user is None
    assert error is not None

    challenge = session.scalar(
        select(OTPChallenge).where(
            OTPChallenge.email == "new@example.com"
        )
    )

    assert challenge.attempts == 1


def test_expired_otp_is_rejected(session, mock_email):
    otp_service.start_signup(
        session,
        email="new@example.com",
        password="StrongPassword123!",
    )

    challenge = session.scalar(
        select(OTPChallenge).where(
            OTPChallenge.email == "new@example.com"
        )
    )
    challenge.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    session.commit()

    user, error = otp_service.verify_otp(
        session,
        email="new@example.com",
        purpose="signup",
        code=mock_email[0]["code"],
    )

    assert user is None
    assert "expired" in error.lower()


def test_resend_obeys_cooldown(session, mock_email):
    otp_service.start_signup(
        session,
        email="new@example.com",
        password="StrongPassword123!",
    )

    success, message = otp_service.resend_otp(
        session,
        email="new@example.com",
        purpose="signup",
    )

    assert not success
    assert "wait" in message.lower()
    assert len(mock_email) == 1
