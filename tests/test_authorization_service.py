
import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.base import Base
from database.orm_models import User, Email, Investigation
from services.authorization_service import (
    AuthorizationError,
    can_access_investigation,
    get_accessible_investigation,
    get_accessible_investigations,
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
def setup_data(session):
    admin = User(
        email="admin@example.com",
        password_hash="test-hash",
        role="admin",
        is_active=True,
    )

    analyst1 = User(
        email="analyst1@example.com",
        password_hash="test-hash",
        role="analyst",
        is_active=True,
    )

    analyst2 = User(
        email="analyst2@example.com",
        password_hash="test-hash",
        role="analyst",
        is_active=True,
    )

    inactive_user = User(
        email="inactive@example.com",
        password_hash="test-hash",
        role="analyst",
        is_active=False,
    )

    session.add_all([admin, analyst1, analyst2, inactive_user])
    session.flush()

    email = Email(
        sender="sender@example.com",
        recipient="recipient@example.com",
        content_retained=False,
    )

    session.add(email)
    session.flush()

    owned_investigation = Investigation(
        email_id=email.id,
        created_by_id=analyst1.id,
        status="open",
    )

    assigned_investigation = Investigation(
        email_id=email.id,
        created_by_id=analyst2.id,
        assigned_to_id=analyst1.id,
        status="open",
    )

    other_investigation = Investigation(
        email_id=email.id,
        created_by_id=analyst2.id,
        status="open",
    )

    session.add_all([
        owned_investigation,
        assigned_investigation,
        other_investigation,
    ])
    session.commit()

    return {
        "admin": admin,
        "analyst1": analyst1,
        "analyst2": analyst2,
        "inactive_user": inactive_user,
        "owned": owned_investigation,
        "assigned": assigned_investigation,
        "other": other_investigation,
    }


def test_admin_can_access_any_investigation(session, setup_data):
    data = setup_data

    result = get_accessible_investigation(
        session,
        user=data["admin"],
        investigation_id=data["other"].id,
    )

    assert result.id == data["other"].id


def test_analyst_can_access_owned_investigation(setup_data):
    data = setup_data

    assert can_access_investigation(
        data["analyst1"],
        data["owned"],
    )


def test_analyst_can_access_assigned_investigation(setup_data):
    data = setup_data

    assert can_access_investigation(
        data["analyst1"],
        data["assigned"],
    )


def test_analyst_cannot_access_other_investigation(session, setup_data):
    data = setup_data

    with pytest.raises(AuthorizationError):
        get_accessible_investigation(
            session,
            user=data["analyst1"],
            investigation_id=data["other"].id,
        )


def test_inactive_user_is_denied(setup_data):
    data = setup_data

    assert not can_access_investigation(
        data["inactive_user"],
        data["owned"],
    )


def test_analyst_only_sees_accessible_investigations(
    session,
    setup_data,
):
    data = setup_data

    results = get_accessible_investigations(
        session,
        user=data["analyst1"],
    )

    result_ids = {item.id for item in results}

    assert data["owned"].id in result_ids
    assert data["assigned"].id in result_ids
    assert data["other"].id not in result_ids


def test_unknown_role_is_denied(session, setup_data):
    data = setup_data

    user = User(
        email="unknown-role@example.com",
        password_hash="test-hash",
        role="guest",
        is_active=True,
    )

    # Bypass the role constraint only if the database permits it.
    # The production database should reject invalid roles.
    session.add(user)

    with pytest.raises(Exception):
        session.commit()
