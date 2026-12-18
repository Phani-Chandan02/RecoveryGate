"""Business service for Recovery Points sync/backup and asynchronous Recovery Drills."""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Protocol

from fastapi import Depends, HTTPException, status
from redis.exceptions import RedisError
from rq import Queue
from rq.exceptions import NoSuchJobError
from rq.job import Job
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.models.contract import ContractVersion, RecoveryContract
from app.models.recovery import (
    RecoveryDrill,
    RecoveryMetric,
    RecoveryPoint,
    ValidationResult,
)
from app.recovery.provider import (
    RecoveryProvider,
    RecoveryProviderError,
    RecoverySafetyError,
    validate_disposable_recovery_target,
    validate_source_backup_namespace,
)
from app.recovery.velero_provider import VeleroProvider
from app.schemas.recovery import (
    BackupCreateRequest,
    DrillCreateRequest,
    DrillResponse,
    DrillResultsResponse,
    RecoveryMetricResponse,
    RecoveryPointApproveRequest,
    ValidationResultResponse,
)
from app.services.application_service import get_application_or_404
from app.services.audit_service import record_audit_log
from app.workers.recovery_worker import (
    DRILL_QUEUE_NAME,
    RedisClientProtocol,
    execute_recovery_drill_job,
    get_redis_client,
    mark_drill_cancelled,
)


class DrillQueueProtocol(Protocol):
    """Minimal RQ Queue interface for enqueueing recovery drills."""

    def enqueue(self, f: Any, *args: Any, **kwargs: Any) -> Any: ...


def get_recovery_provider() -> RecoveryProvider:
    """FastAPI dependency returning configured concrete RecoveryProvider."""
    return VeleroProvider()


def get_drill_queue(redis_client: Any | None = None) -> Queue:
    """Construct default RQ Queue for recovery drill background execution."""
    conn = redis_client if redis_client is not None else get_redis_client()
    return Queue(DRILL_QUEUE_NAME, connection=conn)


def get_drill_queue_dep() -> DrillQueueProtocol:
    """FastAPI dependency returning default RQ queue for drill jobs."""
    return get_drill_queue()


def get_redis_dep() -> RedisClientProtocol:
    """FastAPI dependency returning configured Redis client."""
    return get_redis_client()


RecoveryProviderDep = Annotated[RecoveryProvider, Depends(get_recovery_provider)]
DrillQueueDep = Annotated[DrillQueueProtocol, Depends(get_drill_queue_dep)]
RedisClientDep = Annotated[RedisClientProtocol, Depends(get_redis_dep)]


def _metadata_to_json(
    *,
    errors: int,
    warnings: int,
    included_namespaces: list[str],
    completed_at: datetime | None,
    raw_metadata: dict[str, Any],
) -> dict[str, Any]:
    return {
        "errors": errors,
        "warnings": warnings,
        "included_namespaces": included_namespaces,
        "completed_at": completed_at.isoformat() if completed_at else None,
        "raw": raw_metadata,
    }


async def sync_recovery_points(
    db: AsyncSession,
    app_id: uuid.UUID,
    *,
    actor_id: uuid.UUID | None,
    provider: RecoveryProvider | None = None,
) -> list[RecoveryPoint]:
    """Synchronize RecoveryPoint inventory for an application from the RecoveryProvider."""
    app = await get_application_or_404(db, app_id)
    try:
        validate_source_backup_namespace(app.source_namespace)
    except RecoverySafetyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    active_provider = provider or VeleroProvider()
    try:
        backups = await asyncio.to_thread(
            active_provider.list_recovery_points,
            app.source_namespace,
        )
    except RecoveryProviderError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to list backups from provider: {exc}",
        ) from exc

    existing_rows = await db.execute(
        select(RecoveryPoint).where(RecoveryPoint.application_id == app.id)
    )
    existing_by_name = {rp.backup_name: rp for rp in existing_rows.scalars().all()}

    for meta in backups:
        payload_json = _metadata_to_json(
            errors=meta.errors,
            warnings=meta.warnings,
            included_namespaces=meta.included_namespaces,
            completed_at=meta.completed_at,
            raw_metadata=meta.raw_metadata,
        )
        rp = existing_by_name.get(meta.backup_name)
        if rp is None:
            rp = RecoveryPoint(
                application_id=app.id,
                provider=meta.provider,
                backup_name=meta.backup_name,
                backup_uid=meta.backup_uid,
                storage_location=meta.storage_location,
                backup_created_at=meta.created_at,
                status=meta.phase,
                metadata_json=payload_json,
            )
            db.add(rp)
        else:
            rp.backup_uid = meta.backup_uid
            rp.provider = meta.provider
            rp.storage_location = meta.storage_location
            rp.backup_created_at = meta.created_at
            rp.status = meta.phase
            rp.metadata_json = payload_json

    await record_audit_log(
        db,
        user_id=actor_id,
        action="recovery_points_synced",
        resource_type="application",
        resource_id=str(app.id),
        context={"source_namespace": app.source_namespace, "synced_count": len(backups)},
    )
    await db.commit()
    return await list_recovery_points(db, application_id=app.id)


async def trigger_backup(
    db: AsyncSession,
    app_id: uuid.UUID,
    payload: BackupCreateRequest,
    *,
    actor_id: uuid.UUID | None,
    provider: RecoveryProvider | None = None,
) -> RecoveryPoint:
    """Trigger an on-demand Velero backup for an application namespace."""
    app = await get_application_or_404(db, app_id)
    try:
        validate_source_backup_namespace(app.source_namespace)
    except RecoverySafetyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    dup = await db.execute(
        select(RecoveryPoint).where(
            RecoveryPoint.application_id == app.id,
            RecoveryPoint.backup_name == payload.backup_name,
        )
    )
    if dup.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Backup '{payload.backup_name}' already exists for application '{app.name}'",
        )

    active_provider = provider or VeleroProvider()
    try:
        meta = await asyncio.to_thread(
            active_provider.create_backup,
            payload.backup_name,
            app.source_namespace,
            wait=payload.wait,
        )
    except RecoverySafetyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except RecoveryProviderError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Backup creation failed: {exc}",
        ) from exc

    rp = RecoveryPoint(
        application_id=app.id,
        provider=meta.provider,
        backup_name=meta.backup_name,
        backup_uid=meta.backup_uid,
        storage_location=meta.storage_location,
        backup_created_at=meta.created_at,
        status=meta.phase,
        metadata_json=_metadata_to_json(
            errors=meta.errors,
            warnings=meta.warnings,
            included_namespaces=meta.included_namespaces,
            completed_at=meta.completed_at,
            raw_metadata=meta.raw_metadata,
        ),
    )
    db.add(rp)
    await db.flush()
    await record_audit_log(
        db,
        user_id=actor_id,
        action="backup_created",
        resource_type="recovery_point",
        resource_id=str(rp.id),
        context={"application_id": str(app.id), "backup_name": rp.backup_name, "status": rp.status},
    )
    await db.commit()
    return await get_recovery_point_or_404(db, rp.id)


async def list_recovery_points(
    db: AsyncSession,
    *,
    application_id: uuid.UUID | None = None,
) -> list[RecoveryPoint]:
    """List persisted recovery points, optionally filtered by application_id."""
    if application_id is not None:
        await get_application_or_404(db, application_id)
    stmt = select(RecoveryPoint).order_by(RecoveryPoint.backup_created_at.desc())
    if application_id is not None:
        stmt = stmt.where(RecoveryPoint.application_id == application_id)
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def get_recovery_point_or_404(
    db: AsyncSession, recovery_point_id: uuid.UUID
) -> RecoveryPoint:
    """Return RecoveryPoint by ID or raise HTTP 404."""
    result = await db.execute(
        select(RecoveryPoint)
        .where(RecoveryPoint.id == recovery_point_id)
        .execution_options(populate_existing=True)
    )
    rp = result.scalar_one_or_none()
    if rp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"RecoveryPoint {recovery_point_id} not found",
        )
    return rp


async def approve_recovery_point(
    db: AsyncSession,
    recovery_point_id: uuid.UUID,
    payload: RecoveryPointApproveRequest,
    *,
    actor_id: uuid.UUID | None,
) -> RecoveryPoint:
    """Explicitly approve a recovery point for incident recovery (AGENTS.md Rule 10)."""
    rp = await get_recovery_point_or_404(db, recovery_point_id)
    previous = rp.taint_status
    rp.taint_status = "APPROVED_FOR_RECOVERY"
    await record_audit_log(
        db,
        user_id=actor_id,
        action="recovery_point_approved",
        resource_type="recovery_point",
        resource_id=str(rp.id),
        context={"previous_taint_status": previous, "reason": payload.reason},
    )
    await db.commit()
    return await get_recovery_point_or_404(db, rp.id)


async def enqueue_recovery_drill(
    db: AsyncSession,
    payload: DrillCreateRequest,
    *,
    actor_id: uuid.UUID | None,
    queue: DrillQueueProtocol | None = None,
) -> RecoveryDrill:
    """Validate inputs, guarantee idempotency, persist drill, and enqueue RQ job."""
    idempotency_key = payload.idempotency_key or f"drill-{uuid.uuid4()}"

    if payload.idempotency_key is not None:
        existing_res = await db.execute(
            select(RecoveryDrill)
            .options(selectinload(RecoveryDrill.steps))
            .where(RecoveryDrill.idempotency_key == payload.idempotency_key)
            .execution_options(populate_existing=True)
        )
        existing_drill = existing_res.scalar_one_or_none()
        if existing_drill is not None:
            same_params = (
                existing_drill.application_id == payload.application_id
                and existing_drill.contract_version_id == payload.contract_version_id
                and existing_drill.recovery_point_id == payload.recovery_point_id
            )
            if not same_params:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="idempotency_key already used for different drill parameters",
                )
            return existing_drill

    app = await get_application_or_404(db, payload.application_id)

    cv_res = await db.execute(
        select(ContractVersion).where(ContractVersion.id == payload.contract_version_id)
    )
    contract_version = cv_res.scalar_one_or_none()
    if contract_version is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ContractVersion {payload.contract_version_id} not found",
        )

    contract_res = await db.execute(
        select(RecoveryContract).where(RecoveryContract.id == contract_version.contract_id)
    )
    contract = contract_res.scalar_one_or_none()
    if contract is None or contract.application_id != app.id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="ContractVersion does not belong to the specified application",
        )
    if contract_version.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Cannot execute drill against a revoked contract version",
        )
    attestation_cfg = contract_version.content.get("contract_attestation") or {}
    if attestation_cfg.get("signature_required") and contract_version.approval_status != "approved":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Attested contract version must be approved before drill execution",
        )

    rp = await get_recovery_point_or_404(db, payload.recovery_point_id)
    if rp.application_id != app.id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="RecoveryPoint does not belong to the specified application",
        )

    target_namespace = f"recovery-drill-{uuid.uuid4().hex[:8]}"
    try:
        validate_source_backup_namespace(app.source_namespace)
        validate_disposable_recovery_target(
            target_namespace,
            source_namespace=app.source_namespace,
            source_kubeconfig=settings.SOURCE_KUBECONFIG,
            recovery_kubeconfig=settings.RECOVERY_KUBECONFIG,
        )
    except RecoverySafetyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    drill = RecoveryDrill(
        application_id=app.id,
        contract_version_id=contract_version.id,
        recovery_point_id=rp.id,
        idempotency_key=idempotency_key,
        target_namespace=target_namespace,
        status="queued",
        timeout_seconds=payload.timeout_seconds,
        max_retries=payload.max_retries,
        retry_count=0,
        cleanup_after_drill=payload.cleanup_after_drill,
    )
    db.add(drill)
    await db.flush()

    active_queue: DrillQueueProtocol
    try:
        active_queue = queue if queue is not None else get_drill_queue()
        rq_job = active_queue.enqueue(
            execute_recovery_drill_job,
            str(drill.id),
            job_timeout=payload.timeout_seconds + 180,
        )
        drill.rq_job_id = str(rq_job.id)
    except (RedisError, OSError, RuntimeError) as exc:
        drill.status = "failed"
        drill.decision = "REJECT"
        drill.error_message = f"Failed to enqueue recovery drill: {exc}"
        drill.decision_explanation = drill.error_message
        drill.completed_at = datetime.now(UTC)
        await record_audit_log(
            db,
            user_id=actor_id,
            action="drill_enqueue_failed",
            resource_type="recovery_drill",
            resource_id=str(drill.id),
            context={"error": str(exc)},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Failed to enqueue recovery drill job: {exc}",
        ) from exc

    await record_audit_log(
        db,
        user_id=actor_id,
        action="drill_queued",
        resource_type="recovery_drill",
        resource_id=str(drill.id),
        context={
            "application_id": str(app.id),
            "contract_version_id": str(contract_version.id),
            "recovery_point_id": str(rp.id),
            "target_namespace": target_namespace,
            "rq_job_id": drill.rq_job_id,
        },
    )
    await db.commit()
    return await get_drill_or_404(db, drill.id)


async def list_drills(
    db: AsyncSession,
    *,
    application_id: uuid.UUID | None = None,
) -> list[RecoveryDrill]:
    """List recovery drills ordered newest first."""
    stmt = (
        select(RecoveryDrill)
        .options(selectinload(RecoveryDrill.steps))
        .order_by(RecoveryDrill.created_at.desc())
        .execution_options(populate_existing=True)
    )
    if application_id is not None:
        stmt = stmt.where(RecoveryDrill.application_id == application_id)
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def get_drill_or_404(db: AsyncSession, drill_id: uuid.UUID) -> RecoveryDrill:
    """Return RecoveryDrill with execution steps or raise HTTP 404."""
    result = await db.execute(
        select(RecoveryDrill)
        .options(selectinload(RecoveryDrill.steps))
        .where(RecoveryDrill.id == drill_id)
        .execution_options(populate_existing=True)
    )
    drill = result.scalar_one_or_none()
    if drill is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"RecoveryDrill {drill_id} not found",
        )
    return drill


async def get_drill_results(
    db: AsyncSession, drill_id: uuid.UUID
) -> DrillResultsResponse:
    """Return full drill status, steps, validation outcomes, and timing metrics."""
    drill = await get_drill_or_404(db, drill_id)
    val_res = await db.execute(
        select(ValidationResult)
        .where(ValidationResult.drill_id == drill.id)
        .order_by(ValidationResult.executed_at.asc())
    )
    validations = list(val_res.scalars().all())
    metric_res = await db.execute(
        select(RecoveryMetric).where(RecoveryMetric.drill_id == drill.id)
    )
    metric = metric_res.scalar_one_or_none()

    return DrillResultsResponse(
        drill=DrillResponse.model_validate(drill),
        validations=[ValidationResultResponse.model_validate(v) for v in validations],
        metrics=RecoveryMetricResponse.model_validate(metric) if metric is not None else None,
    )


async def cancel_drill(
    db: AsyncSession,
    drill_id: uuid.UUID,
    *,
    actor_id: uuid.UUID | None,
    redis_client: RedisClientProtocol | None = None,
    rq_connection: Any | None = None,
) -> RecoveryDrill:
    """Cancel a queued or active recovery drill safely."""
    drill = await get_drill_or_404(db, drill_id)
    terminal_states = {"completed", "failed", "timed_out", "cancelled"}
    if drill.status in terminal_states:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Drill is already in terminal status '{drill.status}'",
        )

    previous_status = drill.status
    active_redis = redis_client if redis_client is not None else get_redis_client()
    try:
        mark_drill_cancelled(active_redis, drill.id)
    except RedisError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Unable to signal cancellation via Redis: {exc}",
        ) from exc

    if drill.status == "queued":
        if drill.rq_job_id:
            conn = rq_connection if rq_connection is not None else active_redis
            if hasattr(conn, "hgetall"):
                try:
                    job = Job.fetch(drill.rq_job_id, connection=conn)
                    job.cancel()
                except (NoSuchJobError, RedisError, RuntimeError):
                    pass
        drill.status = "cancelled"
        drill.decision = "REJECT"
        drill.decision_explanation = "Drill cancelled by operator before execution."
        drill.error_message = "Drill cancelled by operator before execution."
        drill.completed_at = datetime.now(UTC)
    elif drill.status == "running":
        drill.status = "cancelling"

    await record_audit_log(
        db,
        user_id=actor_id,
        action="drill_cancel_requested",
        resource_type="recovery_drill",
        resource_id=str(drill.id),
        context={"previous_status": previous_status, "new_status": drill.status},
    )
    await db.commit()
    return await get_drill_or_404(db, drill.id)
