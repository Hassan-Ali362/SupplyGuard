import uuid
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.api.errors import AppError, not_found
from supplyguard.config import get_settings
from supplyguard.db import get_db
from supplyguard.models import AuditLog, Membership, Role, User
from supplyguard.security.sessions import resolve_session

DB = Annotated[Session, Depends(get_db)]


def client_ip(request: Request) -> str | None:
    if get_settings().trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # The right-most entry was appended by our own trusted proxy.
            return forwarded.split(",")[-1].strip()[:64]
    return request.client.host if request.client else None


def current_user(request: Request, db: DB) -> User:
    token = request.cookies.get(get_settings().session_cookie_name)
    session = resolve_session(db, token) if token else None
    if session is None:
        raise AppError(401, "unauthenticated", "Sign in to continue")
    request.state.user = session.user
    return session.user


CurrentUser = Annotated[User, Depends(current_user)]


def org_member(min_role: Role = Role.VIEWER) -> Callable[..., Membership]:
    """Resolve the caller's membership in the `org_id` path parameter.

    Non-members get 404 (not 403) so organisation IDs cannot be probed.
    """

    def dependency(org_id: uuid.UUID, user: CurrentUser, db: DB) -> Membership:
        membership = db.scalar(
            select(Membership).where(
                Membership.organization_id == org_id, Membership.user_id == user.id
            )
        )
        if membership is None:
            raise not_found("Organization")
        if membership.role.rank < min_role.rank:
            raise AppError(403, "forbidden", f"This action requires the {min_role.value} role")
        return membership

    return dependency


Viewer = Annotated[Membership, Depends(org_member(Role.VIEWER))]
Member = Annotated[Membership, Depends(org_member(Role.MEMBER))]
Admin = Annotated[Membership, Depends(org_member(Role.ADMIN))]


def audit(
    db: Session,
    request: Request,
    action: str,
    *,
    user: User | None = None,
    org_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: Any = None,
    **details: Any,
) -> None:
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=user.id if user else None,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            ip_address=client_ip(request),
            details=details,
        )
    )
