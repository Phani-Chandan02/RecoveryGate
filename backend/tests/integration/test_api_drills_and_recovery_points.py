"""Integration tests for Recovery Points and Recovery Drills REST APIs + Redis/RQ."""
from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from redis import Redis
from redis.exceptions import RedisError
from rq import Queue
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker

from app.contracts.contract_attestation import PublicKeyRegistry, sign_canonical_bytes
from app.contracts.contract_engine import AssessmentPlan, evaluate_acceptance_decision
from app.contracts.schemas import RecoveryContractDocument
from app.core.config import settings
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.user import User
from app.recovery.provider import (
    BackupMetadata,
    CleanupResult,
    RecoveryProvider,
    RestoreStartResult,
    RestoreStatusResult,
    WorkloadReadinessResult,
    validate_disposable_recovery_target,
)
from app.services import contract_service, recovery_service
from app.validation.base import K8sClusterClient, ValidatorFinding
from app.validation.suite import ValidationSuiteOutput
from app.workers.recovery_worker import create_rq_worker, run_recovery_drill

REPO_ROOT = Path(__file__).resolve().parents[3]


class FakeAPIProvider(RecoveryProvider):
    """Fake RecoveryProvider used by FastAPI sync/backup/drill tests."""

    def __init__(self) -> None:
        self.created_backups: list[str] = []
        self.cleanups: list[tuple[str, str | None]] = []

    def list_recovery_points(self, namespace: str | None = None) -> list[BackupMetadata]:
        if namespace != "gitea":
            return []
        return [
            BackupMetadata(
                backup_name="gitea-poc-backup-02",
                backup_uid="velero-bkp-uid-02",
                provider="velero",
                storage_location="default",
                phase="Completed",
                created_at=datetime.now(UTC) - timedelta(minutes=10),
                completed_at=datetime.now(UTC) - timedelta(minutes=9),
                errors=0,
                warnings=1,
                included_namespaces=["gitea"],
                raw_metadata={"phase": "Completed"},
            )
        ]

    def create_backup(
        self,
        backup_name: str,
        namespace: str,
        *,
        wait: bool = True,
        timeout_seconds: int = 300,
    ) -> BackupMetadata:
        _ = (namespace, wait, timeout_seconds)
        self.created_backups.append(backup_name)
        return BackupMetadata(
            backup_name=backup_name,
            backup_uid=f"uid-{backup_name}",
            provider="velero",
            storage_location="default",
            phase="Completed",
            created_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            included_namespaces=["gitea"],
            raw_metadata={"phase": "Completed"},
        )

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
        return RestoreStartResult(
            restore_name=restore_name,
            restore_uid="rest-uid-api-1",
            backup_name=backup_name,
            target_namespace=target_namespace,
            target_namespace_uid="ns-uid-api-1",
            phase="New",
        )

    def get_restore_status(self, restore_name: str) -> RestoreStatusResult:
        return RestoreStatusResult(
            restore_name=restore_name,
            restore_uid="rest-uid-api-1",
            phase="Completed",
            items_restored=22,
            total_items=22,
            pod_volume_restores_completed=2,
        )

    def wait_for_workloads_ready(
        self,
        target_namespace: str,
        *,
        timeout_seconds: int = 180,
        poll_interval_seconds: float = 3.0,
    ) -> WorkloadReadinessResult:
        validate_disposable_recovery_target(target_namespace)
        return WorkloadReadinessResult(
            ready=True,
            pods_total=2,
            pods_ready=2,
            pvcs_total=2,
            pvcs_bound=2,
            pvc_uids=["pvc-api-1", "pvc-api-2"],
        )

    def cleanup_test_resources(
        self,
        target_namespace: str,
        restore_name: str | None = None,
    ) -> CleanupResult:
        validate_disposable_recovery_target(target_namespace)
        self.cleanups.append((target_namespace, restore_name))
        return CleanupResult(
            target_namespace=target_namespace,
            restore_name=restore_name,
            namespace_deleted=True,
            restore_deleted=True,
            details="ok",
        )


class FakeAPIQueue:
    """In-memory RQ Queue substitute capturing enqueued drill jobs."""

    def __init__(self, *, fail_with: Exception | None = None) -> None:
        self.enqueued: list[tuple[Any, tuple[Any, ...], dict[str, Any]]] = []
        self.fail_with = fail_with

    def enqueue(self, f: Any, *args: Any, **kwargs: Any) -> SimpleNamespace:
        if self.fail_with is not None:
            raise self.fail_with
        job_id = f"fake-rq-{uuid.uuid4().hex[:8]}"
        self.enqueued.append((f, args, kwargs))
        return SimpleNamespace(id=job_id)


class FakeAPIRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    def get(self, name: str) -> bytes | None:
        v = self.store.get(name)
        return v.encode("utf-8") if v is not None else None

    def set(self, name: str, value: str, *, nx: bool = False, ex: int | None = None) -> bool:
        _ = ex
        if nx and name in self.store:
            return False
        self.store[name] = str(value)
        return True

    def delete(self, *names: str) -> int:
        cnt = 0
        for name in names:
            if name in self.store:
                del self.store[name]
                cnt += 1
        return cnt


@pytest.fixture
async def shared_file_db(
    tmp_path: Path,
) -> AsyncGenerator[tuple[AsyncSession, sessionmaker[Session]], None]:
    """File-backed SQLite DB shared safely across async FastAPI and sync worker calls."""
    db_path = tmp_path / "integration_drills.db"
    async_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    async with async_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async_factory = async_sessionmaker(
        bind=async_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    sync_engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    sync_factory = sessionmaker(bind=sync_engine, expire_on_commit=False)

    async with async_factory() as session:
        yield session, sync_factory

    await async_engine.dispose()
    sync_engine.dispose()


@pytest.fixture
async def drill_api(
    shared_file_db: tuple[AsyncSession, sessionmaker[Session]],
) -> AsyncGenerator[
    tuple[
        AsyncClient,
        AsyncSession,
        sessionmaker[Session],
        FakeAPIProvider,
        FakeAPIQueue,
        FakeAPIRedis,
    ],
    None,
]:
    db_session, sync_factory = shared_file_db
    fake_provider = FakeAPIProvider()
    fake_queue = FakeAPIQueue()
    fake_redis = FakeAPIRedis()

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[recovery_service.get_recovery_provider] = lambda: fake_provider
    app.dependency_overrides[recovery_service.get_drill_queue_dep] = lambda: fake_queue
    app.dependency_overrides[recovery_service.get_redis_dep] = lambda: fake_redis

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        yield client, db_session, sync_factory, fake_provider, fake_queue, fake_redis

    app.dependency_overrides.clear()


async def _login_user(
    client: AsyncClient, db_session: AsyncSession, *, email: str, role: str
) -> str:
    user = User(
        email=email,
        password_hash=hash_password("StrongTestPass123!"),
        full_name=f"User {role}",
        role=role,
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongTestPass123!"},
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


@pytest.mark.asyncio
async def test_recovery_points_and_drill_api_end_to_end(
    drill_api: tuple[
        AsyncClient,
        AsyncSession,
        sessionmaker[Session],
        FakeAPIProvider,
        FakeAPIQueue,
        FakeAPIRedis,
    ],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, db_session, sync_factory, fake_provider, fake_queue, fake_redis = drill_api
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
    monkeypatch.setattr(contract_service, "load_trusted_contract_keys", lambda: reg)

    viewer_tok = await _login_user(client, db_session, email="v@rg.org", role="viewer")
    op_tok = await _login_user(client, db_session, email="op@rg.org", role="operator")
    sec_tok = await _login_user(client, db_session, email="sec@rg.org", role="security_engineer")

    # 1. Create Gitea application
    app_resp = await client.post(
        "/api/v1/applications",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={
            "name": "gitea",
            "criticality": "critical",
            "source_namespace": "gitea",
            "components": [],
        },
    )
    assert app_resp.status_code == 201
    app_id = app_resp.json()["id"]

    # 2. Create and sign Contract v2 from repo example
    raw_yaml = (REPO_ROOT / "contracts" / "examples" / "gitea-contract-v2.yaml").read_text(
        encoding="utf-8"
    )
    c_resp = await client.post(
        "/api/v1/contracts",
        headers={"Authorization": f"Bearer {sec_tok}"},
        json={"application_id": app_id, "name": "gitea-contract", "raw_yaml": raw_yaml},
    )
    assert c_resp.status_code == 201
    contract_id = c_resp.json()["id"]
    cv_id = c_resp.json()["versions"][0]["id"]

    canon_resp = await client.post(
        f"/api/v1/contracts/{contract_id}/versions/1/canonical",
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert canon_resp.status_code == 200
    sig_b64 = sign_canonical_bytes(
        canon_resp.json()["canonical_payload_utf8"].encode("utf-8"),
        priv_pem,
    )

    # Unapproved attested contract must be blocked from starting drills (once recovery point exists)
    # 3. Sync & create recovery points (verify RBAC first)
    denied_sync = await client.post(
        f"/api/v1/applications/{app_id}/backups/sync",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert denied_sync.status_code == 403

    sync_resp = await client.post(
        f"/api/v1/applications/{app_id}/backups/sync",
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert sync_resp.status_code == 200
    assert len(sync_resp.json()) == 1
    rp_id = sync_resp.json()[0]["id"]

    # On-demand backup + duplicate guard
    bkp_resp = await client.post(
        f"/api/v1/applications/{app_id}/backups",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={"backup_name": "gitea-manual-01", "wait": True},
    )
    assert bkp_resp.status_code == 201
    dup_bkp = await client.post(
        f"/api/v1/applications/{app_id}/backups",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={"backup_name": "gitea-manual-01", "wait": True},
    )
    assert dup_bkp.status_code == 409

    rp_list = await client.get(
        "/api/v1/recovery-points",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert rp_list.status_code == 200
    assert len(rp_list.json()) == 2

    app_rp_list = await client.get(
        f"/api/v1/applications/{app_id}/recovery-points",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert app_rp_list.status_code == 200
    assert len(app_rp_list.json()) == 2

    viewer_drill_denied = await client.post(
        "/api/v1/drills",
        headers={"Authorization": f"Bearer {viewer_tok}"},
        json={
            "application_id": app_id,
            "contract_version_id": cv_id,
            "recovery_point_id": rp_id,
        },
    )
    assert viewer_drill_denied.status_code == 403

    rp_detail = await client.get(
        f"/api/v1/recovery-points/{rp_id}",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert rp_detail.status_code == 200
    assert rp_detail.json()["backup_name"] == "gitea-poc-backup-02"

    # Unapproved attested contract rejected with 422
    unapproved_drill = await client.post(
        "/api/v1/drills",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={
            "application_id": app_id,
            "contract_version_id": cv_id,
            "recovery_point_id": rp_id,
        },
    )
    assert unapproved_drill.status_code == 422

    # Approve contract
    approve_resp = await client.post(
        f"/api/v1/contracts/{contract_id}/versions/1/approve",
        headers={"Authorization": f"Bearer {sec_tok}"},
        json={"signature_b64": sig_b64, "signer_key_id": "recoverygate-contract-v1"},
    )
    assert approve_resp.status_code == 200

    # 4. Trigger drill + idempotency checks
    drill_req = {
        "application_id": app_id,
        "contract_version_id": cv_id,
        "recovery_point_id": rp_id,
        "idempotency_key": "drill-idem-001",
        "timeout_seconds": 300,
        "max_retries": 1,
        "cleanup_after_drill": True,
    }
    created_drill = await client.post(
        "/api/v1/drills",
        headers={"Authorization": f"Bearer {op_tok}"},
        json=drill_req,
    )
    assert created_drill.status_code == 202
    drill_data = created_drill.json()
    drill_id = drill_data["id"]
    assert drill_data["status"] == "queued"
    assert drill_data["target_namespace"].startswith("recovery-drill-")
    assert len(fake_queue.enqueued) == 1

    # Same idempotency_key replays without duplicate job
    replay = await client.post(
        "/api/v1/drills",
        headers={"Authorization": f"Bearer {op_tok}"},
        json=drill_req,
    )
    assert replay.status_code == 202
    assert replay.json()["id"] == drill_id
    assert len(fake_queue.enqueued) == 1

    # Conflicting params with same idempotency_key rejected with 409
    conflict_req = deepcopy(drill_req)
    conflict_req["recovery_point_id"] = bkp_resp.json()["id"]
    conflict = await client.post(
        "/api/v1/drills",
        headers={"Authorization": f"Bearer {op_tok}"},
        json=conflict_req,
    )
    assert conflict.status_code == 409

    def fake_validator(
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
        findings = [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="PASS",
                mandatory=True,
                evidence_ref=f"test://{target_namespace}/db",
                explanation="ok",
            )
        ]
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

    # 5. Execute enqueued job synchronously via worker and inspect API results
    outcome = run_recovery_drill(
        drill_id,
        session_factory=sync_factory,
        provider=fake_provider,
        redis_client=fake_redis,
        key_registry=reg,
        validation_runner=fake_validator,
        restore_poll_interval=0.0,
        readiness_poll_interval=0.0,
        retry_backoff_seconds=0.0,
    )
    assert outcome == "completed"

    results_resp = await client.get(
        f"/api/v1/drills/{drill_id}/results",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert results_resp.status_code == 200
    res_json = results_resp.json()
    assert res_json["drill"]["status"] == "completed"
    # gitea-contract-v2.yaml enables Part X extensions -> missing checks yield MANUAL_REVIEW
    assert res_json["drill"]["decision"] == "MANUAL_REVIEW"
    assert len(res_json["validations"]) >= 5
    assert res_json["metrics"]["extra_metrics"]["pods_ready"] == 2

    drill_list_resp = await client.get(
        f"/api/v1/drills?application_id={app_id}",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert drill_list_resp.status_code == 200
    assert len(drill_list_resp.json()) == 1

    drill_detail_resp = await client.get(
        f"/api/v1/drills/{drill_id}",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert drill_detail_resp.status_code == 200
    assert drill_detail_resp.json()["id"] == drill_id

    # Cancelling a completed drill returns 409
    bad_cancel = await client.post(
        f"/api/v1/drills/{drill_id}/cancel",
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert bad_cancel.status_code == 409

    # 6. Queued cancellation flow
    queued_resp = await client.post(
        "/api/v1/drills",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={
            "application_id": app_id,
            "contract_version_id": cv_id,
            "recovery_point_id": rp_id,
            "idempotency_key": "drill-cancel-002",
        },
    )
    assert queued_resp.status_code == 202
    cancel_id = queued_resp.json()["id"]

    cancelled = await client.post(
        f"/api/v1/drills/{cancel_id}/cancel",
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    assert cancelled.json()["decision"] == "REJECT"

    # 7. Enqueue outage marks drill failed cleanly and returns 503
    fake_queue.fail_with = RedisError("redis connection refused")
    outage_resp = await client.post(
        "/api/v1/drills",
        headers={"Authorization": f"Bearer {op_tok}"},
        json={
            "application_id": app_id,
            "contract_version_id": cv_id,
            "recovery_point_id": rp_id,
            "idempotency_key": "drill-redis-outage-003",
        },
    )
    assert outage_resp.status_code == 503


def test_real_redis_and_rq_simpleworker_burst_integration() -> None:
    """Verify real Redis + RQ queue enqueue, job cancellation, and SimpleWorker execution."""
    redis_conn = Redis.from_url(settings.REDIS_URL)
    try:
        assert redis_conn.ping() is True
    except RedisError as exc:
        pytest.fail(f"Live Redis required for RQ integration test is unreachable: {exc}")

    queue_name = f"recoverygate-test-{uuid.uuid4().hex[:8]}"
    q = Queue(queue_name, connection=redis_conn)
    try:
        # Enqueue and execute a trivial built-in callable via Windows-safe SimpleWorker
        job = q.enqueue(sum, [10, 20, 12])
        assert job.id is not None

        # Enqueue and cancel a second job before SimpleWorker consumes it
        cancelled_job = q.enqueue(sum, [1, 2])
        cancelled_job.cancel()

        worker = create_rq_worker([q], connection=redis_conn)
        worker.work(burst=True)

        job.refresh()
        assert job.is_finished
        assert job.result == 42

        cancelled_job.refresh()
        assert cancelled_job.get_status() == "canceled"
    finally:
        q.empty()
        redis_conn.close()
