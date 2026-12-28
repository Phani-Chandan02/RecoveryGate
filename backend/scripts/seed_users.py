"""Idempotent local development user bootstrap script (creates RBAC accounts only).

Does NOT create fake applications, drills, metrics, or reports.
Usage:
    $env:RG_BOOTSTRAP_PASSWORD="YourStrongPassword123!"
    python scripts/seed_users.py
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from pathlib import Path

from sqlalchemy import select

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.database import AsyncSessionLocal  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.models.user import AuditLog, User  # noqa: E402

DEFAULT_USERS: tuple[tuple[str, str, str], ...] = (
    ("admin@recoverygate.org", "Platform Administrator", "admin"),
    ("security@recoverygate.org", "Security Engineer", "security_engineer"),
    ("operator@recoverygate.org", "Recovery Operator", "operator"),
    ("viewer@recoverygate.org", "Compliance Auditor", "viewer"),
)


async def seed_rbac_users(password: str) -> None:
    """Create missing RBAC accounts safely without overwriting existing accounts."""
    async with AsyncSessionLocal() as db:
        for email, full_name, role in DEFAULT_USERS:
            existing = await db.execute(select(User).where(User.email == email))
            user = existing.scalar_one_or_none()
            if user is not None:
                print(f"[SKIP] {email} ({user.role}) already exists")
                continue

            new_user = User(
                email=email,
                password_hash=hash_password(password),
                full_name=full_name,
                role=role,
                is_active=True,
            )
            db.add(new_user)
            await db.flush()
            db.add(
                AuditLog(
                    user_id=new_user.id,
                    action="bootstrap.user_seeded",
                    resource_type="user",
                    resource_id=str(new_user.id),
                    context={"email": email, "role": role},
                )
            )
            print(f"[CREATED] {email} ({role})")
        await db.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed local RecoveryGate RBAC users")
    parser.add_argument(
        "--password",
        default=os.environ.get("RG_BOOTSTRAP_PASSWORD"),
        help="Initial password for newly created users (or set RG_BOOTSTRAP_PASSWORD env var)",
    )
    args = parser.parse_args()
    password: str = args.password or getpass.getpass(
        "Enter password for newly created local RBAC accounts (min 8 chars): "
    )
    if len(password) < 8:
        raise SystemExit("Password must be at least 8 characters.")
    asyncio.run(seed_rbac_users(password))


if __name__ == "__main__":
    main()
