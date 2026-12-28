"""Audit Log REST endpoint."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.core.security import DbSession, ViewerUser
from app.schemas.overview import AuditLogResponse
from app.services import overview_service

router = APIRouter()


@router.get(
    "",
    response_model=list[AuditLogResponse],
    summary="List immutable platform audit log events",
)
async def list_audit_logs(
    db: DbSession,
    _user: ViewerUser,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    action: str | None = None,
) -> list[AuditLogResponse]:
    return await overview_service.list_audit_logs(
        db,
        limit=limit,
        action_prefix=action,
    )
