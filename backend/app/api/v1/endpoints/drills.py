"""Recovery Drills REST endpoints."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from app.core.security import DbSession, OperatorUser, ViewerUser
from app.schemas.recovery import (
    DrillCreateRequest,
    DrillResponse,
    DrillResultsResponse,
)
from app.services import recovery_service
from app.services.recovery_service import DrillQueueDep, RedisClientDep

router = APIRouter()


@router.post(
    "",
    response_model=DrillResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Enqueue an asynchronous recovery drill against a disposable cluster target",
)
async def create_drill(
    payload: DrillCreateRequest,
    db: DbSession,
    current_user: OperatorUser,
    queue: DrillQueueDep,
) -> DrillResponse:
    drill = await recovery_service.enqueue_recovery_drill(
        db,
        payload,
        actor_id=current_user.id,
        queue=queue,
    )
    return DrillResponse.model_validate(drill)


@router.get(
    "",
    response_model=list[DrillResponse],
    summary="List recovery drills (optionally filtered by application_id)",
)
async def list_drills(
    db: DbSession,
    _user: ViewerUser,
    application_id: uuid.UUID | None = None,
) -> list[DrillResponse]:
    drills = await recovery_service.list_drills(db, application_id=application_id)
    return [DrillResponse.model_validate(d) for d in drills]


@router.get(
    "/{drill_id}",
    response_model=DrillResponse,
    summary="Get recovery drill status and recorded execution steps",
)
async def get_drill(
    drill_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> DrillResponse:
    drill = await recovery_service.get_drill_or_404(db, drill_id)
    return DrillResponse.model_validate(drill)


@router.get(
    "/{drill_id}/results",
    response_model=DrillResultsResponse,
    summary="Get recovery drill validation findings, timing metrics, and decision",
)
async def get_drill_results(
    drill_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> DrillResultsResponse:
    return await recovery_service.get_drill_results(db, drill_id)


@router.post(
    "/{drill_id}/cancel",
    response_model=DrillResponse,
    summary="Cancel a queued or running recovery drill safely",
)
async def cancel_drill(
    drill_id: uuid.UUID,
    db: DbSession,
    current_user: OperatorUser,
    redis_client: RedisClientDep,
) -> DrillResponse:
    drill = await recovery_service.cancel_drill(
        db,
        drill_id,
        actor_id=current_user.id,
        redis_client=redis_client,
    )
    return DrillResponse.model_validate(drill)
