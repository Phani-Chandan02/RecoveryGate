"""Unit tests for Recovery Drill Worker execution, retries, cancellation, timeouts, and safety."""
from __future__ import annotations

import uuid
from collections.abc import Callable
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from app.contracts.contract_attestation import (
    PublicKeyRegistry,
    canonicalize_contract,
    compute_content_hash,
    sign_canonical_bytes,
)
from app.contracts.contract_engine import (
    AssessmentPlan,
    evaluate_acceptance_decision,
    load_and_validate_contract,
)
from app.contracts.schemas import RecoveryContractDocument
from app.core.config import settings
from app.core.database import Base
from app.models.application import Application
from app.models.contract import ContractVersion, RecoveryContract
from app.models.evidence import EvidenceReport
from app.models.recovery import (
    RecoveryDrill,
    RecoveryMetric,
    RecoveryPoint,
    ValidationResult,
)
from app.models.user import AuditLog
from app.recovery.provider import (
    BackupMetadata,
    CleanupResult,
    RecoveryProvider,
    RecoveryTransientError,
    RestoreStartResult,
    RestoreStatusResult,
    WorkloadReadinessResult,
    validate_disposable_recovery_target,
)
from app.validation.base import K8sClusterClient, ValidatorFinding
from app.validation.suite import ValidationSuiteOutput
from app.workers.recovery_worker import (
    mark_drill_cancelled,
    run_recovery_drill,
)


class FakeRedis:
    """Thread/test-safe minimal Redis substitute supporting nx/ex locks and flags."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    def get(self, name: str) -> bytes | None:
        val = self.store.get(name)
        return val.encode("utf-8") if val is not None else None

    def set(
        self,
        name: str,
        value: str,
        *,
        nx: bool = False,
        ex: int | None = None,
    ) -> bool:
        _ = ex
        if nx and name in self.store:
            return False
        self.store[name] = str(value)
        return True

    def delete(self, *names: str) -> int:
        deleted = 0
        for name in names:
            if name in self.store:
                del self.store[name]
                deleted += 1
        return deleted


class FakeRecoveryProvider(RecoveryProvider):
    """Programmable fake RecoveryProvider recording operations and cleanups."""

    def __init__(
        self,
        *,
        start_hook: Callable[[int, str], None] | None = None,
        status_hook: Callable[[int, str], RestoreStatusResult] | None = None,
        readiness_hook: Callable[[int, str], WorkloadReadinessResult] | None = None,
    ) -> None:
        self.start_hook = start_hook
        self.status_hook = status_hook
        self.readiness_hook = readiness_hook
        self.start_calls: list[dict[str, str]] = []
        self.status_calls: list[str] = []
        self.cleanup_calls: list[tuple[str, str | None]] = []

    def list_recovery_points(self, namespace: str | None = None) -> list[BackupMetadata]:
        return []

    def create_backup(
        self,
        backup_name: str,
        namespace: str,
        *,
        wait: bool = True,
        timeout_seconds: int = 300,
    ) -> BackupMetadata:
        raise NotImplementedError

    def collect_backup_metadata(self, backup_name: str) -> BackupMetadata:
        raise NotImplementedError

    def start_restore(
        self,
        backup_name: str,
        source_namespace: str,
        target_namespace: str,
        *,
        restore_name: str,
        drill_id: str | None = None,
    ) -> RestoreStartResult:
        validate_disposable_recovery_target(target_namespace, source_namespace=source_namespace)
        attempt = len(self.start_calls) + 1
        self.start_calls.append(
            {
                "backup_name": backup_name,
                "source_namespace": source_namespace,
                "target_namespace": target_namespace,
                "restore_name": restore_name,
            }
        )
        if self.start_hook is not None:
            self.start_hook(attempt, restore_name)
        return RestoreStartResult(
            restore_name=restore_name,
            restore_uid=f"velero-restore-uid-{attempt}",
            backup_name=backup_name,
            target_namespace=target_namespace,
            target_namespace_uid=f"ns-uid-{attempt}",
            phase="New",
        )

    def get_restore_status(self, restore_name: str) -> RestoreStatusResult:
        self.status_calls.append(restore_name)
        call_num = len(self.status_calls)
        if self.status_hook is not None:
            return self.status_hook(call_num, restore_name)
        return RestoreStatusResult(
            restore_name=restore_name,
            restore_uid="velero-restore-uid-1",
            phase="Completed",
            errors=0,
            warnings=1,
            items_restored=25,
            total_items=25,
            pod_volume_restores_completed=2,
            pod_volume_restores_failed=0,
        )

    def wait_for_workloads_ready(
        self,
        target_namespace: str,
        *,
        timeout_seconds: int = 180,
        poll_interval_seconds: float = 3.0,
    ) -> WorkloadReadinessResult:
        validate_disposable_recovery_target(target_namespace)
        if self.readiness_hook is not None:
            return self.readiness_hook(timeout_seconds, target_namespace)
        return WorkloadReadinessResult(
            ready=True,
            pods_total=2,
            pods_ready=2,
            pvcs_total=2,
            pvcs_bound=2,
            pvc_uids=["pvc-1", "pvc-2"],
        )

    def cleanup_test_resources(
        self,
        target_namespace: str,
        restore_name: str | None = None,
    ) -> CleanupResult:
        validate_disposable_recovery_target(target_namespace)
        self.cleanup_calls.append((target_namespace, restore_name))
        return CleanupResult(
            target_namespace=target_namespace,
            restore_name=restore_name,
            namespace_deleted=True,
            restore_deleted=True,
            details="cleaned up",
        )


def _make_keypair_and_registry() -> tuple[bytes, PublicKeyRegistry]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    reg = PublicKeyRegistry()
    reg.register_pem("recoverygate-contract-v1", pub_pem)
    return priv_pem, reg


def _make_fake_validation_runner(
    *,
    fail_db: bool = False,
    unknown_trivy: bool = False,
) -> Callable[..., ValidationSuiteOutput]:
    def _runner(
        *,
        contract_doc: RecoveryContractDocument,
        assessment_plan: AssessmentPlan,
        target_namespace: str,
        source_namespace: str,
        elapsed_rto_seconds: int,
        rpo_seconds: int,
        recovery_client: K8sClusterClient,
        source_client: K8sClusterClient | None = None,
        contract_verified: bool = True,
        attestation_bound: bool = True,
        existing_observations: list[ValidatorFinding] | None = None,
    ) -> ValidationSuiteOutput:
        _ = (
            contract_doc,
            source_namespace,
            elapsed_rto_seconds,
            rpo_seconds,
            recovery_client,
            source_client,
        )
        findings: list[ValidatorFinding] = []
        for chk in assessment_plan.checks:
            if not chk.enabled or chk.check_name in (
                "contract_signature",
                "anti_replay_challenge",
            ):
                continue
            outcome = "PASS"
            fail_code: str | None = None
            if fail_db and chk.check_name == "database_integrity":
                outcome = "FAIL"
                fail_code = "DB_INTEGRITY_FAILED"
            elif unknown_trivy and chk.check_name == "trivy_vulnerability_scan":
                outcome = "UNKNOWN"
                fail_code = "TRIVY_BINARY_UNAVAILABLE"
            findings.append(
                ValidatorFinding(
                    category=chk.category,
                    validator_name=chk.check_name,
                    outcome=outcome,  # type: ignore[arg-type]
                    mandatory=chk.mandatory,
                    failure_code=fail_code,
                    evidence_ref=f"test://{target_namespace}/{chk.check_name}",
                    explanation=f"Synthetic {outcome} for {chk.check_name}",
                )
            )
        all_obs = [f.to_observation() for f in (existing_observations or [])] + [
            f.to_observation() for f in findings
        ]
        dec = evaluate_acceptance_decision(
            assessment_plan,
            all_obs,
            contract_verified=contract_verified,
            attestation_bound=attestation_bound,
        )
        return ValidationSuiteOutput(
            findings=findings,
            decision_outcome=dec,
            recovery_order=assessment_plan.recovery_order,
        )

    return _runner


def _seed_drill_fixture(
    session_factory: sessionmaker[Session],
    *,
    priv_pem: bytes,
    target_namespace: str | None = None,
    tamper_content: bool = False,
    is_revoked: bool = False,
    signature_required: bool = True,
    max_retries: int = 2,
    timeout_seconds: int = 60,
    cleanup_after_drill: bool = True,
) -> uuid.UUID:
    raw_yaml = f"""
contract_version: "1.0"
application:
  name: "gitea"
  criticality: "critical"
recovery_objectives:
  rto_seconds: 300
  rpo_seconds: 600
components:
  - name: "postgres"
    type: "database"
    criticality: "critical"
    image_reference: "postgres:16-alpine"
storage:
  required: []
functional_checks: []
data_integrity:
  database_checks: true
  repository_integrity: false
security:
  approved_image_required: false
  enforce_non_root: false
  require_network_policy: false
  trivy_scan: true
  cosign_verify: false
evidence:
  capture_restore_duration: true
  capture_recovery_point: true
  generate_signed_report: true
contract_attestation:
  signature_required: {"true" if signature_required else "false"}
  algorithm: "Ed25519"
  approved_key_ids:
    - "recoverygate-contract-v1"
"""
    parsed = load_and_validate_contract(raw_yaml)
    assert parsed.valid and parsed.parsed_dict is not None
    content = dict(parsed.parsed_dict)
    canonical = canonicalize_contract(content)
    content_hash = compute_content_hash(canonical)
    sig = sign_canonical_bytes(canonical, priv_pem) if signature_required else None

    stored_content = deepcopy(content)
    if tamper_content:
        stored_content["recovery_objectives"]["rto_seconds"] = 999999

    ns = target_namespace or f"recovery-drill-{uuid.uuid4().hex[:8]}"

    with session_factory() as db:
        app = Application(
            name=f"gitea-{uuid.uuid4().hex[:6]}",
            criticality="critical",
            source_namespace="gitea",
        )
        db.add(app)
        db.flush()

        contract = RecoveryContract(
            application_id=app.id,
            name="gitea-contract",
            status="active",
            active_version=1,
        )
        db.add(contract)
        db.flush()

        cv = ContractVersion(
            contract_id=contract.id,
            version_number=1,
            schema_version="1.0",
            raw_yaml=raw_yaml,
            content=stored_content,
            content_hash=content_hash,
            signature=sig,
            signer_key_id="recoverygate-contract-v1" if signature_required else None,
            approval_status="approved",
            approved_at=datetime.now(UTC),
            is_revoked=is_revoked,
        )
        db.add(cv)
        db.flush()

        rp = RecoveryPoint(
            application_id=app.id,
            provider="velero",
            backup_name=f"gitea-backup-{uuid.uuid4().hex[:6]}",
            backup_uid="bkp-uid-1",
            storage_location="default",
            backup_created_at=datetime.now(UTC) - timedelta(minutes=5),
            status="Completed",
        )
        db.add(rp)
        db.flush()

        drill = RecoveryDrill(
            application_id=app.id,
            contract_version_id=cv.id,
            recovery_point_id=rp.id,
            idempotency_key=f"idem-{uuid.uuid4()}",
            target_namespace=ns,
            status="queued",
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            retry_count=0,
            cleanup_after_drill=cleanup_after_drill,
        )
        db.add(drill)
        db.commit()
        return drill.id


@pytest.fixture
def worker_db(tmp_path: Path) -> sessionmaker[Session]:
    db_file = tmp_path / "worker_test.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def test_worker_successful_drill(worker_db: sessionmaker[Session]) -> None:
    priv_pem, registry = _make_keypair_and_registry()
    ev_priv_pem, _ = _make_keypair_and_registry()
    drill_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem)
    fake_redis = FakeRedis()
    fake_provider = FakeRecoveryProvider()

    outcome = run_recovery_drill(
        drill_id,
        session_factory=worker_db,
        provider=fake_provider,
        redis_client=fake_redis,
        key_registry=registry,
        validation_runner=_make_fake_validation_runner(),
        evidence_signing_key=(ev_priv_pem, "recoverygate-evidence-v1"),
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    assert outcome == "completed"
    assert len(fake_provider.start_calls) == 1
    assert len(fake_provider.cleanup_calls) == 1
    # Cluster lock released cleanly
    assert not any(k.startswith("recoverygate:cluster:") for k in fake_redis.store)

    with worker_db() as db:
        drill = db.execute(
            select(RecoveryDrill)
            .options(selectinload(RecoveryDrill.steps))
            .where(RecoveryDrill.id == drill_id)
        ).scalar_one()
        assert drill.status == "completed"
        assert drill.decision == "ACCEPT"
        assert drill.velero_restore_uid == "velero-restore-uid-1"
        assert drill.target_namespace_uid == "ns-uid-1"
        assert drill.actual_rto_seconds is not None and drill.actual_rto_seconds >= 0
        assert drill.actual_rpo_seconds is not None and drill.actual_rpo_seconds >= 290
        step_names = [s.step_name for s in sorted(drill.steps, key=lambda x: x.step_order)]
        assert step_names == [
            "contract_verification",
            "acquire_cluster_lock",
            "velero_restore_start",
            "velero_restore_wait",
            "workload_readiness",
            "application_and_security_validation",
            "cleanup_recovery_resources",
        ]
        vals = (
            db.execute(select(ValidationResult).where(ValidationResult.drill_id == drill_id))
            .scalars()
            .all()
        )
        outcomes_by_name = {v.validator_name: v.outcome for v in vals}
        assert outcomes_by_name["contract_signature"] == "PASS"
        assert outcomes_by_name["anti_replay_challenge"] == "PASS"
        assert outcomes_by_name["velero_restore_status"] == "PASS"
        assert outcomes_by_name["database_integrity"] == "PASS"
        assert outcomes_by_name["trivy_vulnerability_scan"] == "PASS"
        assert outcomes_by_name["evidence_report_signing"] == "PASS"
        metric = db.execute(
            select(RecoveryMetric).where(RecoveryMetric.drill_id == drill_id)
        ).scalar_one()
        assert metric.extra_metrics["pods_ready"] == 2
        assert metric.extra_metrics["pvc_uids"] == ["pvc-1", "pvc-2"]
        rp = db.get(RecoveryPoint, drill.recovery_point_id)
        assert rp is not None and rp.last_drill_decision == "ACCEPT"
        report = db.execute(
            select(EvidenceReport).where(EvidenceReport.drill_id == drill_id)
        ).scalar_one()
        assert report.decision == "ACCEPT"
        assert report.report_hash_sha256.startswith("sha256:")


def test_worker_unknown_or_failed_validator_controls_decision(
    worker_db: sessionmaker[Session],
) -> None:
    priv_pem, registry = _make_keypair_and_registry()
    ev_priv_pem, _ = _make_keypair_and_registry()

    unknown_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem)
    run_recovery_drill(
        unknown_id,
        session_factory=worker_db,
        provider=FakeRecoveryProvider(),
        redis_client=FakeRedis(),
        key_registry=registry,
        validation_runner=_make_fake_validation_runner(unknown_trivy=True),
        evidence_signing_key=(ev_priv_pem, "recoverygate-evidence-v1"),
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    reject_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem)
    run_recovery_drill(
        reject_id,
        session_factory=worker_db,
        provider=FakeRecoveryProvider(),
        redis_client=FakeRedis(),
        key_registry=registry,
        validation_runner=_make_fake_validation_runner(fail_db=True),
        evidence_signing_key=(ev_priv_pem, "recoverygate-evidence-v1"),
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    with worker_db() as db:
        d_unknown = db.get(RecoveryDrill, unknown_id)
        d_reject = db.get(RecoveryDrill, reject_id)
        assert d_unknown is not None and d_unknown.decision == "MANUAL_REVIEW"
        assert d_reject is not None and d_reject.decision == "REJECT"


def test_worker_rejects_tampered_and_revoked_contracts(worker_db: sessionmaker[Session]) -> None:
    priv_pem, registry = _make_keypair_and_registry()
    tampered_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem, tamper_content=True)
    provider = FakeRecoveryProvider()
    outcome = run_recovery_drill(
        tampered_id,
        session_factory=worker_db,
        provider=provider,
        redis_client=FakeRedis(),
        key_registry=registry,
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    assert outcome == "failed"
    assert provider.start_calls == []

    revoked_id = _seed_drill_fixture(
        worker_db,
        priv_pem=priv_pem,
        is_revoked=True,
        signature_required=False,
    )
    outcome2 = run_recovery_drill(
        revoked_id,
        session_factory=worker_db,
        provider=provider,
        redis_client=FakeRedis(),
        key_registry=registry,
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    assert outcome2 == "failed"
    assert provider.start_calls == []
    with worker_db() as db:
        val1 = db.execute(
            select(ValidationResult).where(ValidationResult.drill_id == tampered_id)
        ).scalar_one()
        assert val1.failure_code == "CONTRACT_SIGNATURE_MISMATCH"
        val2 = db.execute(
            select(ValidationResult).where(ValidationResult.drill_id == revoked_id)
        ).scalar_one()
        assert val2.failure_code == "CONTRACT_VERSION_REVOKED"


def test_worker_retries_transient_error_then_succeeds(worker_db: sessionmaker[Session]) -> None:
    priv_pem, registry = _make_keypair_and_registry()
    drill_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem, max_retries=2)

    def flaky_start(attempt: int, _restore_name: str) -> None:
        if attempt == 1:
            raise RecoveryTransientError("temporary API server EOF")

    ev_priv_pem, _ = _make_keypair_and_registry()
    provider = FakeRecoveryProvider(start_hook=flaky_start)
    outcome = run_recovery_drill(
        drill_id,
        session_factory=worker_db,
        provider=provider,
        redis_client=FakeRedis(),
        key_registry=registry,
        validation_runner=_make_fake_validation_runner(),
        evidence_signing_key=(ev_priv_pem, "recoverygate-evidence-v1"),
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    assert outcome == "completed"
    assert len(provider.start_calls) == 2
    assert len(provider.cleanup_calls) == 2  # cleanup after attempt 1 failure + attempt 2 success
    with worker_db() as db:
        drill = db.get(RecoveryDrill, drill_id)
        assert drill is not None
        assert drill.retry_count == 1
        assert drill.decision == "ACCEPT"
        audits = (
            db.execute(select(AuditLog).where(AuditLog.resource_id == str(drill_id)))
            .scalars()
            .all()
        )
        assert any(a.action == "drill_retry_scheduled" for a in audits)


def test_worker_permanent_failure_no_retry_and_cleanup(worker_db: sessionmaker[Session]) -> None:
    priv_pem, registry = _make_keypair_and_registry()
    drill_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem, max_retries=2)

    provider = FakeRecoveryProvider(
        status_hook=lambda _c, name: RestoreStatusResult(
            restore_name=name,
            restore_uid="u-fail",
            phase="Failed",
            errors=1,
            warnings=0,
        )
    )
    outcome = run_recovery_drill(
        drill_id,
        session_factory=worker_db,
        provider=provider,
        redis_client=FakeRedis(),
        key_registry=registry,
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    assert outcome == "failed"
    assert len(provider.start_calls) == 1
    assert len(provider.cleanup_calls) == 1
    with worker_db() as db:
        drill = db.get(RecoveryDrill, drill_id)
        assert drill is not None
        assert drill.retry_count == 0
        assert drill.decision == "REJECT"


def test_worker_prestart_and_mid_restore_cancellation(worker_db: sessionmaker[Session]) -> None:
    priv_pem, registry = _make_keypair_and_registry()
    pre_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem)
    fake_redis = FakeRedis()
    mark_drill_cancelled(fake_redis, pre_id)
    provider = FakeRecoveryProvider()

    assert (
        run_recovery_drill(
            pre_id,
            session_factory=worker_db,
            provider=provider,
            redis_client=fake_redis,
            key_registry=registry,
            restore_poll_interval=0.0,
            readiness_poll_interval=0.0,
            retry_backoff_seconds=0.0,
        )
        == "cancelled"
    )
    assert provider.start_calls == []

    # Mid-restore cancellation during restore status polling
    mid_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem)
    mid_redis = FakeRedis()

    def cancelling_status(_c: int, name: str) -> RestoreStatusResult:
        mark_drill_cancelled(mid_redis, mid_id)
        return RestoreStatusResult(restore_name=name, restore_uid="u-1", phase="InProgress")

    mid_provider = FakeRecoveryProvider(status_hook=cancelling_status)
    assert (
        run_recovery_drill(
            mid_id,
            session_factory=worker_db,
            provider=mid_provider,
            redis_client=mid_redis,
            key_registry=registry,
            restore_poll_interval=0.0,
            readiness_poll_interval=0.0,
            retry_backoff_seconds=0.0,
        )
        == "cancelled"
    )
    assert len(mid_provider.cleanup_calls) == 1


def test_worker_timeout_concurrency_limit_and_safety_guard(
    worker_db: sessionmaker[Session],
) -> None:
    priv_pem, registry = _make_keypair_and_registry()

    # Concurrency exhaustion blocks lock acquisition -> exhausted -> failed
    conc_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem, max_retries=0)
    conc_redis = FakeRedis()
    conc_redis.set(
        f"recoverygate:cluster:{settings.RECOVERY_CLUSTER_ID}:slot:0",
        "other-drill",
        nx=True,
    )
    provider = FakeRecoveryProvider()
    assert (
        run_recovery_drill(
            conc_id,
            session_factory=worker_db,
            provider=provider,
            redis_client=conc_redis,
            key_registry=registry,
            max_concurrency=1,
            restore_poll_interval=0.0,
            readiness_poll_interval=0.0,
            retry_backoff_seconds=0.0,
        )
        == "failed"
    )
    assert provider.start_calls == []

    # Timeout during readiness check -> timed_out + cleanup
    timeout_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem, timeout_seconds=0, max_retries=0)
    timed_out_provider = FakeRecoveryProvider(
        status_hook=lambda _c, name: RestoreStatusResult(
            restore_name=name, restore_uid="u-to", phase="InProgress"
        )
    )
    assert (
        run_recovery_drill(
            timeout_id,
            session_factory=worker_db,
            provider=timed_out_provider,
            redis_client=FakeRedis(),
            key_registry=registry,
            restore_poll_interval=0.0,
            readiness_poll_interval=0.0,
            retry_backoff_seconds=0.0,
        )
        == "timed_out"
    )
    assert len(timed_out_provider.cleanup_calls) == 1

    # Forbidden target namespace refuses restore & cleanup
    unsafe_id = _seed_drill_fixture(worker_db, priv_pem=priv_pem, target_namespace="gitea")
    unsafe_provider = FakeRecoveryProvider()
    assert (
        run_recovery_drill(
            unsafe_id,
            session_factory=worker_db,
            provider=unsafe_provider,
            redis_client=FakeRedis(),
            key_registry=registry,
            restore_poll_interval=0.0,
            readiness_poll_interval=0.0,
            retry_backoff_seconds=0.0,
        )
        == "failed"
    )
    assert unsafe_provider.start_calls == []
    assert unsafe_provider.cleanup_calls == []
    with worker_db() as db:
        audits = (
            db.execute(select(AuditLog).where(AuditLog.resource_id == str(unsafe_id)))
            .scalars()
            .all()
        )
        assert any(a.action == "drill_safety_violation" for a in audits)
