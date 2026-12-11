
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.base import Base
from database.orm_models import User
from services.auth_service import (
    hash_password,
    verify_password,
    authenticate_user,
)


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


def test_password_hashing():
    password = "StrongPassword123!"
    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed)
    assert not verify_password("WrongPassword", hashed)


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        hash_password("")


def test_successful_authentication(session, active_user):
    user = authenticate_user(
        session,
        email="analyst@example.com",
        password="StrongPassword123!",
    )

    assert user is not None
    assert user.id == active_user.id


def test_email_is_case_insensitive(session, active_user):
    user = authenticate_user(
        session,
        email="  ANALYST@EXAMPLE.COM  ",
        password="StrongPassword123!",
    )

    assert user is not None


def test_wrong_password_rejected(session, active_user):
    user = authenticate_user(
        session,
        email="analyst@example.com",
        password="WrongPassword123!",
    )

    assert user is None


def test_unknown_user_rejected(session):
    user = authenticate_user(
        session,
        email="unknown@example.com",
        password="StrongPassword123!",
    )

    assert user is None


def test_inactive_user_rejected(session):
    user = User(
        email="inactive@example.com",
        password_hash=hash_password("StrongPassword123!"),
        role="analyst",
        is_active=False,
    )

    session.add(user)
    session.commit()

    result = authenticate_user(
        session,
        email="inactive@example.com",
        password="StrongPassword123!",
    )

    assert result is None
