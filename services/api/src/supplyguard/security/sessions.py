import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from supplyguard.config import get_settings
from supplyguard.models import User, UserSession

# Avoid a database write on every request; refresh last_seen at most this often.
_TOUCH_INTERVAL = timedelta(minutes=5)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User, ip: str | None, user_agent: str | None) -> str:
    """Create a session and return the raw token (only ever sent to the client)."""
    token = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    db.add(
        UserSession(
            user_id=user.id,
            token_hash=_hash_token(token),
            expires_at=now + timedelta(hours=get_settings().session_ttl_hours),
            last_seen_at=now,
            ip_address=ip,
            user_agent=(user_agent or "")[:512] or None,
        )
    )
    return token


def resolve_session(db: Session, token: str) -> UserSession | None:
    now = datetime.now(UTC)
    session = db.scalar(
        select(UserSession).where(
            UserSession.token_hash == _hash_token(token),
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
    )
    if session is None or not session.user.is_active:
        return None
    if session.last_seen_at is None or now - session.last_seen_at > _TOUCH_INTERVAL:
        session.last_seen_at = now
        db.commit()
    return session


def revoke_session(db: Session, token: str) -> None:
    session = db.scalar(select(UserSession).where(UserSession.token_hash == _hash_token(token)))
    if session and session.revoked_at is None:
        session.revoked_at = datetime.now(UTC)
