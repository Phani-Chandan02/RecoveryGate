"""Asynchronous RQ Recovery Drill Worker with safety, locking, retries, and cleanup."""
from __future__ import annotations

import inspect
import logging
import os
import secrets
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from redis import Redis
from rq import Queue, SimpleWorker, Worker
from rq.timeouts import TimerDeathPenalty
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.contracts.contract_attestation import PublicKeyRegistry
from app.contracts.contract_engine import (
    DecisionOutcome,
    evaluate_acceptance_decision,
    load_and_validate_contract,
)
from app.contracts.signature_verifier import verify_contract_before_execution
from app.core.config import settings
from app.evidence.report_signer import load_evidence_signing_private_key
from app.models.application import Application
from app.models.contract import ContractVersion
from app.models.recovery import (
    DrillStep,
    RecoveryDrill,
    RecoveryMetric,
    RecoveryPoint,
    ValidationResult,
)
from app.models.security import AttestationChallenge, PvcBaseline, SecretFingerprint
from app.models.user import AuditLog
from app.recovery.provider import (
    RecoveryPermanentError,
    RecoveryProvider,
    RecoveryProviderError,
    RecoverySafetyError,
    RecoveryTransientError,
    WorkloadReadinessResult,
)
from app.recovery.velero_provider import VeleroProvider
from app.security.secret_lineage import load_hmac_fingerprint_key
from app.services.contract_service import load_trusted_contract_keys
from app.services.evidence_service import persist_signed_report_sync
from app.services.pvc_forensics_service import load_trusted_baseline_keys
from app.validation.base import K8sClusterClient, ValidatorFinding
from app.validation.suite import ValidationSuiteOutput, run_drill_validation_suite

logger = logging.getLogger(__name__)

DRILL_QUEUE_NAME = "recoverygate-drills"
TERMINAL_RESTORE_PHASES = frozenset({"Completed", "PartiallyFailed", "Failed", "FailedValidation"})

ValidationRunner = Callable[..., ValidationSuiteOutput]


class RedisClientProtocol(Protocol):
    """Minimal Redis interface required for drill cancellation and cluster locking."""

    def get(self, name: str) -> Any: ...
    def set(
        self,
        name: str,
        value: str,
        *,
        nx: bool = False,
        ex: int | None = None,
    ) -> Any: ...
    def delete(self, *names: str) -> Any: ...


class DrillCancelledError(RuntimeError):
    """Raised when an operator cancels a queued or running drill."""


class DrillTimeoutError(RecoveryTransientError):
    """Raised when a drill exceeds its configured timeout_seconds."""


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


_sync_session_factory: sessionmaker[Session] | None = None


def get_sync_session_factory() -> sessionmaker[Session]:
    """Return lazily-created synchronous SQLAlchemy sessionmaker for RQ workers."""
    global _sync_session_factory
    if _sync_session_factory is None:
        engine = create_engine(settings.database_url_sync, pool_pre_ping=True)
        _sync_session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    return _sync_session_factory


def get_redis_client() -> Redis[bytes]:
    """Return a Redis client bound to configured REDIS_URL."""
    return Redis.from_url(settings.REDIS_URL)


def cancel_flag_key(drill_id: str | uuid.UUID) -> str:
    """Return Redis key used to signal cancellation of a running drill."""
    return f"recoverygate:drill:cancel:{drill_id}"


def mark_drill_cancelled(
    redis_client: RedisClientProtocol,
    drill_id: str | uuid.UUID,
    *,
    ttl_seconds: int = 86400,
) -> None:
    """Set cancellation flag in Redis so an active worker stops safely."""
    redis_client.set(cancel_flag_key(drill_id), "1", ex=ttl_seconds)


def _decode_redis_value(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, bytes):
        return val.decode("utf-8")
    return str(val)


def is_drill_cancelled(
    db: Session,
    redis_client: RedisClientProtocol | None,
    drill_id: uuid.UUID,
) -> bool:
    """Check both DB drill status and Redis cancel flag for cancellation."""
    if redis_client is not None:
        flag = _decode_redis_value(redis_client.get(cancel_flag_key(drill_id)))
        if flag == "1":
            return True
    status_val = db.execute(
        select(RecoveryDrill.status).where(RecoveryDrill.id == drill_id)
    ).scalar_one_or_none()
    return status_val in {"cancelling", "cancelled"}


class ClusterConcurrencyLock:
    """Slot-based bounded concurrency lock per recovery cluster stored in Redis."""

    def __init__(
        self,
        redis_client: RedisClientProtocol | None,
        *,
        cluster_id: str,
        max_concurrency: int,
        owner_token: str,
        ttl_seconds: int = 3600,
    ) -> None:
        self._redis = redis_client
        self._cluster_id = cluster_id
        self._max_concurrency = max(1, max_concurrency)
        self._token = owner_token
        self._ttl_seconds = ttl_seconds
        self._acquired_slot_key: str | None = None

    def acquire(self) -> bool:
        """Acquire one free concurrency slot for this cluster, or return False."""
        if self._redis is None:
            return True
        for slot_idx in range(self._max_concurrency):
            slot_key = f"recoverygate:cluster:{self._cluster_id}:slot:{slot_idx}"
            acquired = self._redis.set(
                slot_key,
                self._token,
                nx=True,
                ex=self._ttl_seconds,
            )
            if acquired:
                self._acquired_slot_key = slot_key
                return True
        return False

    def release(self) -> None:
        """Release the acquired slot only if we still own it."""
        if self._redis is None or self._acquired_slot_key is None:
            return
        current = _decode_redis_value(self._redis.get(self._acquired_slot_key))
        if current == self._token:
            self._redis.delete(self._acquired_slot_key)
        self._acquired_slot_key = None


@dataclass
class _DrillRecorder:
    """Helper managing DrillStep ordering, ValidationResults, and AuditLogs."""

    db: Session
    drill: RecoveryDrill
    next_step_order: int = field(init=False)

    def __post_init__(self) -> None:
        max_order = self.db.execute(
            select(func.coalesce(func.max(DrillStep.step_order), 0)).where(
                DrillStep.drill_id == self.drill.id
            )
        ).scalar_one()
        self.next_step_order = int(max_order) + 1

    def start_step(self, step_name: str, details: dict[str, Any] | None = None) -> DrillStep:
        step = DrillStep(
            drill_id=self.drill.id,
            step_name=step_name,
            step_order=self.next_step_order,
            status="running",
            details=details or {},
            started_at=datetime.now(UTC),
        )
        self.next_step_order += 1
        self.db.add(step)
        self.db.commit()
        return step

    def finish_step(
        self,
        step: DrillStep,
        *,
        status: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        step.status = status
        if details:
            merged = dict(step.details or {})
            merged.update(details)
            step.details = merged
        step.completed_at = datetime.now(UTC)
        self.db.commit()

    def add_validation(
        self,
        *,
        category: str,
        validator_name: str,
        outcome: str,
        mandatory: bool,
        evidence_ref: str,
        findings: dict[str, Any],
        failure_code: str | None = None,
    ) -> None:
        self.db.add(
            ValidationResult(
                drill_id=self.drill.id,
                category=category,
                validator_name=validator_name,
                outcome=outcome,
                failure_code=failure_code,
                mandatory=mandatory,
                findings=findings,
                evidence_ref=evidence_ref,
                executed_at=datetime.now(UTC),
            )
        )
        self.db.commit()

    def audit(
        self,
        *,
        action: str,
        context: dict[str, Any] | None = None,
    ) -> None:
        self.db.add(
            AuditLog(
                user_id=None,
                action=action,
                resource_type="recovery_drill",
                resource_id=str(self.drill.id),
                context=context or {},
            )
        )
        self.db.commit()


def _verify_contract_step(
    db: Session,
    recorder: _DrillRecorder,
    contract_version: ContractVersion,
    key_registry: PublicKeyRegistry,
) -> bool:
    """Verify contract integrity and Ed25519 signature before Kubernetes operations."""
    step = recorder.start_step(
        "contract_verification",
        {
            "contract_version_id": str(contract_version.id),
            "version": contract_version.version_number,
        },
    )
    latest_approved = db.execute(
        select(func.max(ContractVersion.version_number)).where(
            ContractVersion.contract_id == contract_version.contract_id,
            ContractVersion.approval_status == "approved",
            ContractVersion.is_revoked.is_(False),
        )
    ).scalar_one_or_none()

    result = verify_contract_before_execution(
        contract_content=dict(contract_version.content),
        expected_content_hash=contract_version.content_hash,
        signature_b64=contract_version.signature,
        signer_key_id=contract_version.signer_key_id,
        key_registry=key_registry,
        is_revoked=contract_version.is_revoked,
        version_number=contract_version.version_number,
        latest_approved_version=latest_approved,
        rollback_authorized=False,
        expires_at=_ensure_utc(contract_version.expires_at),
    )
    evidence_ref = f"contract://{contract_version.id}/v{contract_version.version_number}"

    if not result.verified:
        recorder.add_validation(
            category="attestation",
            validator_name="contract_signature",
            outcome="FAIL",
            mandatory=True,
            failure_code=result.failure_code,
            evidence_ref=evidence_ref,
            findings={
                "message": result.message,
                "recomputed_hash": result.recomputed_hash,
                "signer_key_id": contract_version.signer_key_id,
            },
        )
        recorder.finish_step(
            step,
            status="failed",
            details={"failure_code": result.failure_code, "message": result.message},
        )
        now = datetime.now(UTC)
        recorder.drill.status = "failed"
        recorder.drill.decision = result.decision_override or "REJECT"
        recorder.drill.decision_explanation = result.message
        recorder.drill.error_message = result.message
        recorder.drill.completed_at = now
        db.commit()
        recorder.audit(
            action="drill_contract_rejected",
            context={
                "contract_version_id": str(contract_version.id),
                "failure_code": result.failure_code,
            },
        )
        return False

    recorder.add_validation(
        category="attestation",
        validator_name="contract_signature",
        outcome="PASS",
        mandatory=True,
        failure_code=None,
        evidence_ref=evidence_ref,
        findings={
            "message": result.message,
            "recomputed_hash": result.recomputed_hash,
            "signer_key_id": contract_version.signer_key_id,
        },
    )
    recorder.finish_step(
        step,
        status="completed",
        details={"recomputed_hash": result.recomputed_hash},
    )
    return True


def _run_cleanup(
    recorder: _DrillRecorder,
    provider: RecoveryProvider,
    *,
    restore_name: str | None,
    attempt: int,
) -> None:
    """Execute safe cleanup of the disposable namespace and Velero restore CR."""
    step = recorder.start_step(
        "cleanup_recovery_resources",
        {
            "attempt": attempt,
            "target_namespace": recorder.drill.target_namespace,
            "restore_name": restore_name,
        },
    )
    try:
        cleanup_res = provider.cleanup_test_resources(
            recorder.drill.target_namespace,
            restore_name=restore_name,
        )
        recorder.finish_step(
            step,
            status="completed",
            details={
                "namespace_deleted": cleanup_res.namespace_deleted,
                "restore_deleted": cleanup_res.restore_deleted,
                "details": cleanup_res.details,
            },
        )
    except RecoveryProviderError as exc:
        logger.warning("Cleanup failed for drill %s: %s", recorder.drill.id, exc)
        recorder.finish_step(step, status="failed", details={"error": str(exc)})


def _wait_restore_terminal(
    db: Session,
    recorder: _DrillRecorder,
    provider: RecoveryProvider,
    redis_client: RedisClientProtocol | None,
    *,
    restore_name: str,
    attempt: int,
    deadline_monotonic: float,
    poll_interval_seconds: float,
) -> int:
    """Poll Velero restore status until terminal state, returning restore duration seconds."""
    step = recorder.start_step(
        "velero_restore_wait",
        {"attempt": attempt, "restore_name": restore_name},
    )
    wait_start = time.monotonic()

    while True:
        if is_drill_cancelled(db, redis_client, recorder.drill.id):
            recorder.finish_step(step, status="cancelled", details={"reason": "cancelled"})
            raise DrillCancelledError("Drill cancelled while waiting for restore completion.")

        if time.monotonic() >= deadline_monotonic:
            recorder.finish_step(step, status="failed", details={"reason": "timeout"})
            raise DrillTimeoutError(
                f"Timed out waiting for Velero restore '{restore_name}' after "
                f"{recorder.drill.timeout_seconds}s"
            )

        status_res = provider.get_restore_status(restore_name)
        if status_res.phase in TERMINAL_RESTORE_PHASES:
            restore_duration = max(0, int(time.monotonic() - wait_start))
            has_failure = (
                status_res.phase != "Completed"
                or status_res.errors > 0
                or status_res.pod_volume_restores_failed > 0
            )
            evidence_ref = f"velero://restore/{restore_name}"
            recorder.add_validation(
                category="restore",
                validator_name="velero_restore_status",
                outcome="FAIL" if has_failure else "PASS",
                mandatory=True,
                failure_code="VELERO_RESTORE_FAILED" if has_failure else None,
                evidence_ref=evidence_ref,
                findings={
                    "phase": status_res.phase,
                    "errors": status_res.errors,
                    "warnings": status_res.warnings,
                    "items_restored": status_res.items_restored,
                    "total_items": status_res.total_items,
                    "pod_volume_restores_completed": status_res.pod_volume_restores_completed,
                    "pod_volume_restores_failed": status_res.pod_volume_restores_failed,
                },
            )
            if has_failure:
                msg = (
                    f"Velero restore '{restore_name}' ended with phase={status_res.phase}, "
                    f"errors={status_res.errors}, "
                    f"pod_volume_restores_failed={status_res.pod_volume_restores_failed}"
                )
                recorder.finish_step(step, status="failed", details={"error": msg})
                if status_res.pod_volume_restores_failed > 0:
                    raise RecoveryTransientError(msg)
                raise RecoveryPermanentError(msg)

            recorder.finish_step(
                step,
                status="completed",
                details={
                    "phase": status_res.phase,
                    "items_restored": status_res.items_restored,
                    "warnings": status_res.warnings,
                    "duration_seconds": restore_duration,
                },
            )
            return restore_duration

        if poll_interval_seconds > 0:
            time.sleep(poll_interval_seconds)


def _check_workload_readiness(
    db: Session,
    recorder: _DrillRecorder,
    provider: RecoveryProvider,
    redis_client: RedisClientProtocol | None,
    *,
    attempt: int,
    deadline_monotonic: float,
    poll_interval_seconds: float,
) -> WorkloadReadinessResult:
    """Wait for restored Pods and PVCs and record mandatory validation evidence."""
    step = recorder.start_step(
        "workload_readiness",
        {"attempt": attempt, "target_namespace": recorder.drill.target_namespace},
    )
    if is_drill_cancelled(db, redis_client, recorder.drill.id):
        recorder.finish_step(step, status="cancelled", details={"reason": "cancelled"})
        raise DrillCancelledError("Drill cancelled prior to workload readiness checks.")

    remaining = max(1, int(deadline_monotonic - time.monotonic()))
    readiness = provider.wait_for_workloads_ready(
        recorder.drill.target_namespace,
        timeout_seconds=remaining,
        poll_interval_seconds=poll_interval_seconds,
    )

    if is_drill_cancelled(db, redis_client, recorder.drill.id):
        recorder.finish_step(step, status="cancelled", details={"reason": "cancelled"})
        raise DrillCancelledError("Drill cancelled during workload readiness checks.")

    recorder.add_validation(
        category="workload",
        validator_name="kubernetes_workload_readiness",
        outcome="PASS" if readiness.ready else "FAIL",
        mandatory=True,
        failure_code=None if readiness.ready else "WORKLOAD_NOT_READY",
        evidence_ref=f"k8s://{recorder.drill.target_namespace}/pods",
        findings={
            "pods_total": readiness.pods_total,
            "pods_ready": readiness.pods_ready,
            "pod_details": readiness.pod_details,
            "error": readiness.error,
        },
    )
    pvc_ok = readiness.pvcs_total == readiness.pvcs_bound
    recorder.add_validation(
        category="storage",
        validator_name="kubernetes_pvc_binding",
        outcome="PASS" if pvc_ok else "FAIL",
        mandatory=True,
        failure_code=None if pvc_ok else "PVC_NOT_BOUND",
        evidence_ref=f"k8s://{recorder.drill.target_namespace}/pvcs",
        findings={
            "pvcs_total": readiness.pvcs_total,
            "pvcs_bound": readiness.pvcs_bound,
            "pvc_uids": readiness.pvc_uids,
            "pvc_details": readiness.pvc_details,
        },
    )

    if not readiness.ready:
        err = readiness.error or "Restored workloads or PVCs did not become ready"
        recorder.finish_step(step, status="failed", details={"error": err})
        if time.monotonic() >= deadline_monotonic:
            raise DrillTimeoutError(err)
        raise RecoveryPermanentError(err)

    recorder.finish_step(
        step,
        status="completed",
        details={
            "pods_ready": readiness.pods_ready,
            "pods_total": readiness.pods_total,
            "pvcs_bound": readiness.pvcs_bound,
            "pvcs_total": readiness.pvcs_total,
        },
    )
    return readiness


def _finalize_drill_outcome(
    db: Session,
    recorder: _DrillRecorder,
    *,
    status: str,
    decision: str,
    explanation: str,
    error_message: str | None,
    rto_seconds: int | None = None,
    rpo_seconds: int | None = None,
    audit_action: str,
) -> str:
    """Persist terminal drill state and audit entry."""
    drill = recorder.drill
    drill.status = status
    drill.decision = decision
    drill.decision_explanation = explanation
    drill.error_message = error_message
    drill.completed_at = datetime.now(UTC)
    if rto_seconds is not None:
        drill.actual_rto_seconds = rto_seconds
    if rpo_seconds is not None:
        drill.actual_rpo_seconds = rpo_seconds
    db.commit()
    recorder.audit(
        action=audit_action,
        context={
            "status": status,
            "decision": decision,
            "retry_count": drill.retry_count,
            "error": error_message,
        },
    )
    return status


def _execute_single_attempt(
    db: Session,
    recorder: _DrillRecorder,
    provider: RecoveryProvider,
    redis_client: RedisClientProtocol | None,
    *,
    app: Application,
    recovery_point: RecoveryPoint,
    cluster_id: str,
    max_concurrency: int,
    attempt: int,
    deadline_monotonic: float,
    restore_poll_interval: float,
    readiness_poll_interval: float,
    state_holder: dict[str, str | None],
) -> tuple[int, WorkloadReadinessResult]:
    """Run one restore + readiness attempt under per-cluster concurrency control."""
    lock_step = recorder.start_step(
        "acquire_cluster_lock",
        {"attempt": attempt, "cluster_id": cluster_id, "max_concurrency": max_concurrency},
    )
    lock = ClusterConcurrencyLock(
        redis_client,
        cluster_id=cluster_id,
        max_concurrency=max_concurrency,
        owner_token=f"{recorder.drill.id}:a{attempt}",
        ttl_seconds=max(60, recorder.drill.timeout_seconds + 120),
    )
    if not lock.acquire():
        recorder.finish_step(
            lock_step,
            status="failed",
            details={"reason": "Cluster concurrency limit reached"},
        )
        raise RecoveryTransientError(
            f"Recovery cluster '{cluster_id}' reached concurrency limit ({max_concurrency})"
        )
    recorder.finish_step(lock_step, status="completed", details={"cluster_id": cluster_id})

    try:
        if is_drill_cancelled(db, redis_client, recorder.drill.id):
            raise DrillCancelledError("Drill cancelled prior to initiating restore.")

        restore_name = f"rg-{str(recorder.drill.id)[:8]}-a{attempt}"
        state_holder["restore_name"] = restore_name

        start_step = recorder.start_step(
            "velero_restore_start",
            {
                "attempt": attempt,
                "backup_name": recovery_point.backup_name,
                "source_namespace": app.source_namespace,
                "target_namespace": recorder.drill.target_namespace,
                "restore_name": restore_name,
            },
        )
        start_res = provider.start_restore(
            backup_name=recovery_point.backup_name,
            source_namespace=app.source_namespace,
            target_namespace=recorder.drill.target_namespace,
            restore_name=restore_name,
            drill_id=str(recorder.drill.id),
        )
        recorder.drill.velero_restore_name = start_res.restore_name
        recorder.drill.velero_restore_uid = start_res.restore_uid
        recorder.drill.target_namespace_uid = start_res.target_namespace_uid
        db.commit()
        recorder.finish_step(
            start_step,
            status="completed",
            details={
                "restore_uid": start_res.restore_uid,
                "target_namespace_uid": start_res.target_namespace_uid,
                "phase": start_res.phase,
            },
        )

        restore_duration = _wait_restore_terminal(
            db,
            recorder,
            provider,
            redis_client,
            restore_name=restore_name,
            attempt=attempt,
            deadline_monotonic=deadline_monotonic,
            poll_interval_seconds=restore_poll_interval,
        )
        readiness = _check_workload_readiness(
            db,
            recorder,
            provider,
            redis_client,
            attempt=attempt,
            deadline_monotonic=deadline_monotonic,
            poll_interval_seconds=readiness_poll_interval,
        )
        return restore_duration, readiness
    finally:
        lock.release()


def run_recovery_drill(
    drill_id: str | uuid.UUID,
    *,
    session_factory: Callable[[], Session] | None = None,
    provider: RecoveryProvider | None = None,
    redis_client: RedisClientProtocol | None = None,
    key_registry: PublicKeyRegistry | None = None,
    validation_runner: ValidationRunner | None = None,
    evidence_signing_key: tuple[bytes, str] | None = None,
    max_concurrency: int | None = None,
    restore_poll_interval: float = 3.0,
    readiness_poll_interval: float = 3.0,
    retry_backoff_seconds: float = 2.0,
) -> str:
    """Execute a complete isolated recovery drill lifecycle in an RQ worker."""
    parsed_id = drill_id if isinstance(drill_id, uuid.UUID) else uuid.UUID(str(drill_id))
    make_session = session_factory or get_sync_session_factory()
    active_provider = provider or VeleroProvider()
    active_redis = redis_client if redis_client is not None else get_redis_client()
    active_keys = key_registry if key_registry is not None else load_trusted_contract_keys()
    concurrency_limit = (
        max_concurrency if max_concurrency is not None else settings.WORKER_CONCURRENCY
    )

    with make_session() as db:
        drill = db.get(RecoveryDrill, parsed_id)
        if drill is None:
            raise ValueError(f"RecoveryDrill '{parsed_id}' does not exist")

        recorder = _DrillRecorder(db=db, drill=drill)
        if is_drill_cancelled(db, active_redis, drill.id):
            return _finalize_drill_outcome(
                db,
                recorder,
                status="cancelled",
                decision="REJECT",
                explanation="Drill cancelled before worker execution started.",
                error_message="Drill cancelled before worker execution started.",
                audit_action="drill_cancelled",
            )

        drill.status = "running"
        drill.started_at = drill.started_at or datetime.now(UTC)
        db.commit()

        app = db.get(Application, drill.application_id)
        contract_version = db.get(ContractVersion, drill.contract_version_id)
        recovery_point = db.get(RecoveryPoint, drill.recovery_point_id)
        if app is None or contract_version is None or recovery_point is None:
            return _finalize_drill_outcome(
                db,
                recorder,
                status="failed",
                decision="REJECT",
                explanation="Missing application, contract version, or recovery point reference.",
                error_message="Foreign-key referenced recovery entity could not be loaded.",
                audit_action="drill_failed",
            )

        if not _verify_contract_step(db, recorder, contract_version, active_keys):
            return "failed"

        drill_mono_start = time.monotonic()
        deadline_mono = drill_mono_start + drill.timeout_seconds
        started_utc = _ensure_utc(drill.started_at) or datetime.now(UTC)
        backup_utc = _ensure_utc(recovery_point.backup_created_at) or started_utc
        rpo_seconds = max(0, int((started_utc - backup_utc).total_seconds()))

        state_holder: dict[str, str | None] = {"restore_name": drill.velero_restore_name}
        total_attempts = drill.max_retries + 1

        for attempt in range(1, total_attempts + 1):
            cleanup_done = False
            try:
                restore_duration, readiness = _execute_single_attempt(
                    db,
                    recorder,
                    active_provider,
                    active_redis,
                    app=app,
                    recovery_point=recovery_point,
                    cluster_id=settings.RECOVERY_CLUSTER_ID,
                    max_concurrency=concurrency_limit,
                    attempt=attempt,
                    deadline_monotonic=deadline_mono,
                    restore_poll_interval=restore_poll_interval,
                    readiness_poll_interval=readiness_poll_interval,
                    state_holder=state_holder,
                )

                if is_drill_cancelled(db, active_redis, drill.id):
                    raise DrillCancelledError("Drill cancelled prior to application validation.")

                val_step = recorder.start_step(
                    "application_and_security_validation",
                    {"attempt": attempt, "target_namespace": drill.target_namespace},
                )
                val_mono_start = time.monotonic()
                parsed_contract = load_and_validate_contract(contract_version.raw_yaml)
                if (
                    not parsed_contract.valid
                    or parsed_contract.document is None
                    or parsed_contract.assessment_plan is None
                ):
                    recorder.finish_step(
                        val_step,
                        status="failed",
                        details={"error": "Stored contract YAML failed schema validation."},
                    )
                    raise RecoveryPermanentError(
                        "Stored contract YAML could not be parsed into an AssessmentPlan."
                    )

                # Anti-replay challenge bound to Kubernetes Restore UID + Namespace UID (Add-On 2)
                att_cfg = parsed_contract.document.contract_attestation
                attestation_bound = True
                anti_replay_findings: list[ValidatorFinding] = []
                if att_cfg.signature_required and att_cfg.anti_replay.required:
                    now_utc = datetime.now(UTC)
                    restore_uid = drill.velero_restore_uid or ""
                    namespace_uid = drill.target_namespace_uid or ""
                    uid_ok = (not att_cfg.anti_replay.bind_restore_uid or bool(restore_uid)) and (
                        not att_cfg.anti_replay.bind_namespace_uid or bool(namespace_uid)
                    )
                    ttl = timedelta(seconds=att_cfg.anti_replay.nonce_ttl_seconds)
                    challenge = AttestationChallenge(
                        drill_id=drill.id,
                        nonce=secrets.token_urlsafe(24),
                        contract_version_id=contract_version.id,
                        restore_uid=restore_uid,
                        namespace_uid=namespace_uid,
                        pvc_uids=list(readiness.pvc_uids),
                        issued_at=now_utc,
                        expires_at=now_utc + ttl,
                        consumed_at=now_utc if uid_ok else None,
                        status="consumed" if uid_ok else "failed",
                    )
                    db.add(challenge)
                    db.commit()
                    attestation_bound = uid_ok
                    anti_replay_findings.append(
                        ValidatorFinding(
                            category="attestation",
                            validator_name="anti_replay_challenge",
                            outcome="PASS" if uid_ok else "FAIL",
                            mandatory=True,
                            failure_code=None if uid_ok else "ANTI_REPLAY_UID_BINDING_FAILED",
                            evidence_ref=f"challenge://{challenge.id}",
                            explanation=(
                                "Single-use anti-replay challenge bound to Kubernetes UIDs."
                                if uid_ok
                                else "Missing required restore_uid or target_namespace_uid binding."
                            ),
                            findings={
                                "nonce": challenge.nonce,
                                "restore_uid": restore_uid,
                                "namespace_uid": namespace_uid,
                                "pvc_uids": list(readiness.pvc_uids),
                            },
                        )
                    )

                existing_db_vals = (
                    db.execute(
                        select(ValidationResult).where(ValidationResult.drill_id == drill.id)
                    )
                    .scalars()
                    .all()
                )
                existing_findings = [
                    ValidatorFinding(
                        category=v.category,
                        validator_name=v.validator_name,
                        outcome=v.outcome,  # type: ignore[arg-type]
                        mandatory=v.mandatory,
                        failure_code=v.failure_code,
                        evidence_ref=v.evidence_ref,
                        explanation=str(
                            (v.findings or {}).get("explanation") or v.failure_code or v.outcome
                        ),
                        findings=dict(v.findings or {}),
                    )
                    for v in existing_db_vals
                ]
                existing_plus_challenge = [*existing_findings, *anti_replay_findings]

                if isinstance(active_provider, VeleroProvider):
                    rec_kubeconfig = active_provider.config.recovery_kubeconfig
                    src_kubeconfig = active_provider.config.source_kubeconfig
                    kubectl_bin = active_provider.config.kubectl_binary
                else:
                    rec_kubeconfig = settings.RECOVERY_KUBECONFIG
                    src_kubeconfig = settings.SOURCE_KUBECONFIG
                    kubectl_bin = settings.KUBECTL_BINARY

                recovery_client = K8sClusterClient(rec_kubeconfig, kubectl_binary=kubectl_bin)
                source_client = K8sClusterClient(src_kubeconfig, kubectl_binary=kubectl_bin)
                active_validator = validation_runner or run_drill_validation_suite

                pvc_baselines = list(
                    db.execute(
                        select(PvcBaseline).where(PvcBaseline.application_id == app.id)
                    )
                    .scalars()
                    .all()
                )
                secret_baselines = list(
                    db.execute(
                        select(SecretFingerprint).where(
                            SecretFingerprint.application_id == app.id
                        )
                    )
                    .scalars()
                    .all()
                )
                baseline_registry = load_trusted_baseline_keys().merge(active_keys)

                pre_val_rto = max(0, int(time.monotonic() - drill_mono_start))
                val_kwargs: dict[str, Any] = {
                    "contract_doc": parsed_contract.document,
                    "assessment_plan": parsed_contract.assessment_plan,
                    "target_namespace": drill.target_namespace,
                    "source_namespace": app.source_namespace,
                    "elapsed_rto_seconds": pre_val_rto,
                    "rpo_seconds": rpo_seconds,
                    "recovery_client": recovery_client,
                    "source_client": source_client,
                    "contract_verified": True,
                    "attestation_bound": attestation_bound,
                    "existing_observations": existing_plus_challenge,
                }
                sig_params = inspect.signature(active_validator).parameters
                accepts_var_kw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values()
                )
                optional_ext_kwargs = {
                    "application_id": str(app.id),
                    "pvc_baselines": pvc_baselines,
                    "baseline_key_registry": baseline_registry,
                    "secret_fingerprints": secret_baselines,
                    "hmac_key_material": load_hmac_fingerprint_key(),
                }
                for ext_k, ext_v in optional_ext_kwargs.items():
                    if accepts_var_kw or ext_k in sig_params:
                        val_kwargs[ext_k] = ext_v

                suite_out = active_validator(**val_kwargs)

                active_signing_key = (
                    evidence_signing_key
                    if evidence_signing_key is not None
                    else load_evidence_signing_private_key()
                )
                extra_findings: list[ValidatorFinding] = list(anti_replay_findings)
                if parsed_contract.document.evidence.generate_signed_report:
                    if active_signing_key is None:
                        extra_findings.append(
                            ValidatorFinding(
                                category="evidence",
                                validator_name="evidence_report_signing",
                                outcome="UNKNOWN",
                                mandatory=True,
                                failure_code="EVIDENCE_SIGNING_KEY_UNAVAILABLE",
                                evidence_ref=f"evidence://{drill.id}",
                                explanation=(
                                    "Evidence signing private key unavailable; "
                                    "signed report cannot be generated."
                                ),
                            )
                        )
                    else:
                        extra_findings.append(
                            ValidatorFinding(
                                category="evidence",
                                validator_name="evidence_report_signing",
                                outcome="PASS",
                                mandatory=True,
                                evidence_ref=f"evidence://{drill.id}",
                                explanation=f"Signed with Ed25519 key '{active_signing_key[1]}'.",
                            )
                        )

                all_new_findings = [*suite_out.findings, *extra_findings]
                for finding in all_new_findings:
                    recorder.add_validation(
                        category=finding.category,
                        validator_name=finding.validator_name,
                        outcome=finding.outcome,
                        mandatory=finding.mandatory,
                        failure_code=finding.failure_code,
                        evidence_ref=finding.evidence_ref,
                        findings={**finding.findings, "explanation": finding.explanation},
                    )

                final_observations = [
                    *[f.to_observation() for f in existing_findings],
                    *[f.to_observation() for f in all_new_findings],
                ]
                final_decision: DecisionOutcome = evaluate_acceptance_decision(
                    parsed_contract.assessment_plan,
                    final_observations,
                    contract_verified=True,
                    attestation_bound=attestation_bound,
                )

                validation_duration = max(0, int(time.monotonic() - val_mono_start))
                # Measure true workflow-complete RTO prior to disposable teardown.
                total_rto = max(0, int(time.monotonic() - drill_mono_start))
                completed_utc = datetime.now(UTC)

                recorder.finish_step(
                    val_step,
                    status="completed",
                    details={
                        "decision": final_decision.decision,
                        "passed": final_decision.passed_count,
                        "failed": final_decision.failed_count,
                        "unknown": final_decision.unknown_count,
                        "error": final_decision.error_count,
                        "duration_seconds": validation_duration,
                    },
                )

                metric = RecoveryMetric(
                    drill_id=drill.id,
                    restore_duration_seconds=restore_duration,
                    validation_duration_seconds=validation_duration,
                    pvc_scan_duration_seconds=suite_out.pvc_scan_duration_seconds,
                    network_probe_duration_seconds=suite_out.network_probe_duration_seconds,
                    total_rto_seconds=total_rto,
                    rpo_seconds=rpo_seconds,
                    extra_metrics={
                        "attempts": attempt,
                        "pods_ready": readiness.pods_ready,
                        "pods_total": readiness.pods_total,
                        "pvcs_bound": readiness.pvcs_bound,
                        "pvcs_total": readiness.pvcs_total,
                        "pvc_uids": readiness.pvc_uids,
                        "recovery_order": suite_out.recovery_order,
                    },
                )
                db.add(metric)
                drill.decision = final_decision.decision
                drill.decision_explanation = final_decision.explanation
                drill.completed_at = completed_utc
                drill.actual_rto_seconds = total_rto
                drill.actual_rpo_seconds = rpo_seconds
                recovery_point.last_drill_decision = final_decision.decision
                recovery_point.last_tested_at = completed_utc
                db.commit()

                all_vals_for_report = (
                    db.execute(
                        select(ValidationResult)
                        .where(ValidationResult.drill_id == drill.id)
                        .order_by(ValidationResult.executed_at.asc())
                    )
                    .scalars()
                    .all()
                )
                if active_signing_key is not None:
                    persist_signed_report_sync(
                        db,
                        drill=drill,
                        app=app,
                        contract_version=contract_version,
                        recovery_point=recovery_point,
                        validations=list(all_vals_for_report),
                        metric=metric,
                        decision_outcome=final_decision,
                        recovery_order=suite_out.recovery_order,
                        signing_key=active_signing_key,
                    )

                if drill.cleanup_after_drill:
                    _run_cleanup(
                        recorder,
                        active_provider,
                        restore_name=state_holder["restore_name"],
                        attempt=attempt,
                    )
                cleanup_done = True

                return _finalize_drill_outcome(
                    db,
                    recorder,
                    status="completed",
                    decision=final_decision.decision,
                    explanation=final_decision.explanation,
                    error_message=None,
                    rto_seconds=total_rto,
                    rpo_seconds=rpo_seconds,
                    audit_action="drill_completed",
                )

            except DrillCancelledError as exc:
                if drill.cleanup_after_drill and state_holder["restore_name"] is not None:
                    _run_cleanup(
                        recorder,
                        active_provider,
                        restore_name=state_holder["restore_name"],
                        attempt=attempt,
                    )
                return _finalize_drill_outcome(
                    db,
                    recorder,
                    status="cancelled",
                    decision="REJECT",
                    explanation=str(exc),
                    error_message=str(exc),
                    audit_action="drill_cancelled",
                )

            except DrillTimeoutError as exc:
                if drill.cleanup_after_drill and state_holder["restore_name"] is not None:
                    _run_cleanup(
                        recorder,
                        active_provider,
                        restore_name=state_holder["restore_name"],
                        attempt=attempt,
                    )
                return _finalize_drill_outcome(
                    db,
                    recorder,
                    status="timed_out",
                    decision="REJECT",
                    explanation=str(exc),
                    error_message=str(exc),
                    audit_action="drill_timed_out",
                )

            except RecoverySafetyError as exc:
                # Never retry or run destructive cleanup when a safety guard triggered.
                return _finalize_drill_outcome(
                    db,
                    recorder,
                    status="failed",
                    decision="REJECT",
                    explanation=f"Safety guard halted recovery drill: {exc}",
                    error_message=str(exc),
                    audit_action="drill_safety_violation",
                )

            except RecoveryTransientError as exc:
                will_retry = attempt < total_attempts and time.monotonic() < deadline_mono
                if state_holder["restore_name"] is not None and (
                    will_retry or drill.cleanup_after_drill
                ):
                    _run_cleanup(
                        recorder,
                        active_provider,
                        restore_name=state_holder["restore_name"],
                        attempt=attempt,
                    )
                    state_holder["restore_name"] = None

                if will_retry:
                    drill.retry_count = attempt
                    drill.error_message = str(exc)
                    db.commit()
                    recorder.audit(
                        action="drill_retry_scheduled",
                        context={"attempt": attempt, "error": str(exc)},
                    )
                    if retry_backoff_seconds > 0:
                        time.sleep(retry_backoff_seconds)
                    continue

                return _finalize_drill_outcome(
                    db,
                    recorder,
                    status="failed",
                    decision="REJECT",
                    explanation=f"Recovery drill failed after {attempt} attempt(s): {exc}",
                    error_message=str(exc),
                    audit_action="drill_failed",
                )

            except (RecoveryPermanentError, Exception) as exc:
                if not cleanup_done and (
                    drill.cleanup_after_drill and state_holder["restore_name"] is not None
                ):
                    _run_cleanup(
                        recorder,
                        active_provider,
                        restore_name=state_holder["restore_name"],
                        attempt=attempt,
                    )
                return _finalize_drill_outcome(
                    db,
                    recorder,
                    status="failed",
                    decision="REJECT",
                    explanation=f"Non-retryable drill failure: {exc}",
                    error_message=str(exc),
                    audit_action="drill_failed",
                )

        return "failed"


def execute_recovery_drill_job(drill_id: str) -> str:
    """RQ worker job entrypoint accepting JSON-serialisable drill UUID string."""
    return run_recovery_drill(drill_id)


class WindowsSimpleWorker(SimpleWorker):
    """Windows-safe RQ worker using TimerDeathPenalty without fork() or SIGALRM."""

    death_penalty_class = TimerDeathPenalty  # type: ignore[assignment]


def create_rq_worker(
    queues: Sequence[Queue] | None = None,
    *,
    connection: Any | None = None,
) -> Worker:
    """Create platform-appropriate RQ worker (non-forking + TimerDeathPenalty on Windows)."""
    conn = connection if connection is not None else get_redis_client()
    active_queues = (
        list(queues) if queues is not None else [Queue(DRILL_QUEUE_NAME, connection=conn)]
    )
    if os.name == "nt":
        return WindowsSimpleWorker(active_queues, connection=conn)
    return Worker(active_queues, connection=conn)


if __name__ == "__main__":
    create_rq_worker().work()
