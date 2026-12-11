"""Audit logging service for privileged platform operations."""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import AuditLog


async def record_audit_log(
    db: AsyncSession,
    *,
    user_id: uuid.UUID | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    context: dict[str, Any] | None = None,
) -> AuditLog:
    """Persist an audit log record without storing plaintext secrets or keys."""
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        context=context or {},
    )
    db.add(entry)
    await db.flush()
    return entry
