import re
import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, Request, Response
from sqlalchemy import func, select

from supplyguard.api.deps import DB, CurrentUser, audit, client_ip
from supplyguard.api.errors import AppError
from supplyguard.api.schemas import LoginIn, MembershipOut, MeOut, OrgOut, RegisterIn, UserOut
from supplyguard.config import get_settings
from supplyguard.models import Membership, Organization, Role, User
from supplyguard.security import ratelimit
from supplyguard.security.passwords import hash_password, needs_rehash, verify_password
from supplyguard.security.sessions import create_session, revoke_session

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_cookie(response: Response, token: str) -> None:
    s = get_settings()
    response.set_cookie(
        s.session_cookie_name,
        token,
        max_age=s.session_ttl_hours * 3600,
        httponly=True,
        secure=s.session_cookie_secure,
        samesite="lax",
        path="/",
    )


def _me(user: User) -> MeOut:
    return MeOut(
        user=UserOut.model_validate(user),
        memberships=[
            MembershipOut(organization=OrgOut.model_validate(m.organization), role=m.role)
            for m in sorted(user.memberships, key=lambda m: m.created_at)
        ],
    )


def _slug(base: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")[:40] or "workspace"
    return f"{cleaned}-{secrets.token_hex(3)}"


@router.post("/register", response_model=MeOut, status_code=201)
def register(body: RegisterIn, request: Request, response: Response, db: DB) -> MeOut:
    if not get_settings().allow_registration:
        raise AppError(403, "registration_closed", "New accounts are not open on this server")
    ratelimit.hit("register", client_ip(request) or "unknown", get_settings().rate_register)
    email = body.email.lower()
    if db.scalar(select(func.count()).select_from(User).where(User.email == email)):
        raise AppError(409, "email_taken", "An account with this email already exists")

    user = User(
        email=email, password_hash=hash_password(body.password), display_name=body.display_name
    )
    org = Organization(name=f"{body.display_name}'s workspace", slug=_slug(email.split("@")[0]))
    db.add_all([user, org])
    db.flush()
    db.add(Membership(organization_id=org.id, user_id=user.id, role=Role.OWNER))
    audit(
        db,
        request,
        "user.registered",
        user=user,
        org_id=org.id,
        target_type="user",
        target_id=user.id,
    )
    token = create_session(db, user, client_ip(request), request.headers.get("user-agent"))
    db.commit()
    db.refresh(user)
    _set_cookie(response, token)
    return _me(user)


@router.post("/login", response_model=MeOut)
def login(body: LoginIn, request: Request, response: Response, db: DB) -> MeOut:
    s = get_settings()
    email = body.email.lower()
    ratelimit.hit("login-ip", client_ip(request) or "unknown", s.rate_login)
    ratelimit.hit("login-email", email, s.rate_login)

    user = db.scalar(select(User).where(User.email == email))
    if not verify_password(user.password_hash if user else None, body.password) or not (
        user and user.is_active
    ):
        audit(db, request, "auth.login_failed", email_domain=email.split("@")[-1])
        db.commit()
        raise AppError(401, "invalid_credentials", "Invalid email or password")

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.last_login_at = datetime.now(UTC)
    audit(db, request, "auth.login", user=user, target_type="user", target_id=user.id)
    token = create_session(db, user, client_ip(request), request.headers.get("user-agent"))
    db.commit()
    _set_cookie(response, token)
    return _me(user)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, db: DB) -> None:
    s = get_settings()
    if token := request.cookies.get(s.session_cookie_name):
        revoke_session(db, token)
        db.commit()
    response.delete_cookie(s.session_cookie_name, path="/")


@router.get("/me", response_model=MeOut)
def me(user: CurrentUser) -> MeOut:
    return _me(user)
