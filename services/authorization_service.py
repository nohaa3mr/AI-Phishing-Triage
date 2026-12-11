
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.orm_models import User, Investigation


class AuthorizationError(Exception):
    """Raised when a user attempts an unauthorized operation."""


def can_access_investigation(
    user: User,
    investigation: Investigation,
) -> bool:
    """Check whether a user can access an investigation."""

    if not user.is_active:
        return False

    if user.role == "admin":
        return True

    if user.role != "analyst":
        return False

    return (
        investigation.created_by_id == user.id
        or investigation.assigned_to_id == user.id
    )


def get_accessible_investigation(
    session: Session,
    *,
    user: User,
    investigation_id: UUID,
) -> Investigation:
    """Retrieve an investigation only if the user is authorized."""

    if not user.is_active or user.role not in {"admin", "analyst"}:
        raise AuthorizationError("Access denied.")

    statement = select(Investigation).where(
        Investigation.id == investigation_id
    )

    if user.role == "analyst":
        statement = statement.where(
            (Investigation.created_by_id == user.id)
            | (Investigation.assigned_to_id == user.id)
        )

    investigation = session.scalar(statement)

    if investigation is None:
        raise AuthorizationError(
            "Investigation not found or access denied."
        )

    return investigation


def get_accessible_investigations(
    session: Session,
    *,
    user: User,
) -> list[Investigation]:
    """List investigations accessible to the current user."""

    if not user.is_active or user.role not in {"admin", "analyst"}:
        raise AuthorizationError("Access denied.")

    statement = select(Investigation)

    if user.role == "analyst":
        statement = statement.where(
            (Investigation.created_by_id == user.id)
            | (Investigation.assigned_to_id == user.id)
        )

    return list(session.scalars(statement).all())
