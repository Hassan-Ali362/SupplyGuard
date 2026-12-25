"""Commands for whoever runs the server, inside the api container:

    python -m supplyguard.admin create-user someone@example.com
    python -m supplyguard.admin reset-password someone@example.com
    python -m supplyguard.admin cleanup

There is no email delivery, so a forgotten password is reset here. The password is asked for,
never taken from the command line, where other users of the machine could see it.
"""

import argparse
import getpass
import secrets
import sys
from datetime import UTC, datetime, timedelta

from pydantic import ValidationError
from sqlalchemy import delete, select, update

from supplyguard.api.schemas import RegisterIn
from supplyguard.db import session_scope
from supplyguard.models import AuditLog, Membership, Organization, Role, User, UserSession
from supplyguard.security.passwords import hash_password

KEEP_SESSIONS = timedelta(days=30)


def _ask_password(email: str, name: str) -> str:
    password = getpass.getpass("New password (at least 12 characters): ")
    if getpass.getpass("Again: ") != password:
        sys.exit("The passwords differ")
    try:
        RegisterIn(email=email, password=password, display_name=name)
    except ValidationError as exc:
        sys.exit("; ".join(f"{e['loc'][0]}: {e['msg']}" for e in exc.errors(include_input=False)))
    return password


def create_user(email: str) -> None:
    with session_scope() as db:
        if db.scalar(select(User.id).where(User.email == email)):
            sys.exit("An account with this email already exists")
        name = email.split("@")[0]
        user = User(
            email=email, password_hash=hash_password(_ask_password(email, name)), display_name=name
        )
        org = Organization(name=f"{name}'s workspace", slug=f"workspace-{secrets.token_hex(6)}")
        db.add_all([user, org])
        db.flush()
        db.add(Membership(organization_id=org.id, user_id=user.id, role=Role.OWNER))
        db.add(AuditLog(action="user.created_by_admin", target_type="user", target_id=str(user.id)))
    print("Account created")


def reset_password(email: str) -> None:
    with session_scope() as db:
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            sys.exit("No account with this email")
        user.password_hash = hash_password(_ask_password(email, user.display_name))
        db.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
        db.add(
            AuditLog(
                action="user.password_reset_by_admin", target_type="user", target_id=str(user.id)
            )
        )
    print("Password changed; all sessions of this account were ended")


def cleanup() -> None:
    """Remove sessions that ended a while ago. They hold an IP address and browser name."""
    cutoff = datetime.now(UTC) - KEEP_SESSIONS
    with session_scope() as db:
        gone = db.execute(delete(UserSession).where(UserSession.expires_at < cutoff)).rowcount
    print(f"{gone} old sessions removed")


def main() -> None:
    parser = argparse.ArgumentParser(prog="supplyguard.admin")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("create-user", "reset-password"):
        commands.add_parser(name).add_argument("email", type=str.lower)
    commands.add_parser("cleanup")
    args = parser.parse_args()
    if args.command == "create-user":
        create_user(args.email)
    elif args.command == "reset-password":
        reset_password(args.email)
    else:
        cleanup()


if __name__ == "__main__":
    main()
