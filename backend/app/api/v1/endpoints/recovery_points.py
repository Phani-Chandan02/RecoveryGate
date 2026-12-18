"""Recovery Points REST endpoints."""
from __future__ import annotations

import uuid

from fastapi import APIRouter

from app.core.security import DbSession, SecurityEngineerUser, ViewerUser
from app.schemas.recovery import RecoveryPointApproveRequest, RecoveryPointResponse
from app.services import recovery_service

router = APIRouter()


@router.get(
    "",
    response_model=list[RecoveryPointResponse],
    summary="List recovery points (optionally filtered by application_id)",
)
async def list_recovery_points(
    db: DbSession,
    _user: ViewerUser,
    application_id: uuid.UUID | None = None,
) -> list[RecoveryPointResponse]:
    points = await recovery_service.list_recovery_points(
        db,
        application_id=application_id,
    )
    return [RecoveryPointResponse.model_validate(rp) for rp in points]


@router.get(
    "/{recovery_point_id}",
    response_model=RecoveryPointResponse,
    summary="Inspect a single recovery point",
)
async def get_recovery_point(
    recovery_point_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> RecoveryPointResponse:
    rp = await recovery_service.get_recovery_point_or_404(db, recovery_point_id)
    return RecoveryPointResponse.model_validate(rp)


@router.post(
    "/{recovery_point_id}/approve",
    response_model=RecoveryPointResponse,
    summary="Explicitly approve a recovery point for incident restoration",
)
async def approve_recovery_point(
    recovery_point_id: uuid.UUID,
    payload: RecoveryPointApproveRequest,
    db: DbSession,
    current_user: SecurityEngineerUser,
) -> RecoveryPointResponse:
    rp = await recovery_service.approve_recovery_point(
        db,
        recovery_point_id,
        payload,
        actor_id=current_user.id,
    )
    return RecoveryPointResponse.model_validate(rp)
