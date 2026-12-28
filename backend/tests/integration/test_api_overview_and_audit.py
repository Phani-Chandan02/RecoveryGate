"""Integration tests for Executive Overview, Audit Logs, and RBAC user listing APIs."""
from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.application import Application, ApplicationComponent
from app.models.contract import ContractVersion, RecoveryContract
from app.models.incident import IncidentCase
from app.models.recovery import RecoveryDrill, RecoveryPoint, ValidationResult
from app.models.user import User


@pytest.mark.asyncio
async def test_overview_audit_logs_and_admin_user_listing() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with session_factory() as db:
        admin = User(
            email="ov-admin@recoverygate.org",
            password_hash=hash_password("StrongPass123!"),
            full_name="Overview Admin",
            role="admin",
            is_active=True,
        )
        viewer = User(
            email="ov-viewer@recoverygate.org",
            password_hash=hash_password("StrongPass123!"),
            full_name="Overview Viewer",
            role="viewer",
            is_active=True,
        )
        db.add_all([admin, viewer])
        await db.commit()

        async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
            yield db

        app.dependency_overrides[get_db] = override_get_db
        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                admin_tok = (
                    await client.post(
                        "/api/v1/auth/login",
                        json={"email": "ov-admin@recoverygate.org", "password": "StrongPass123!"},
                    )
                ).json()["access_token"]
                viewer_tok = (
                    await client.post(
                        "/api/v1/auth/login",
                        json={"email": "ov-viewer@recoverygate.org", "password": "StrongPass123!"},
                    )
                ).json()["access_token"]

                # Viewer cannot list users, admin can
                forbidden = await client.get(
                    "/api/v1/auth/users",
                    headers={"Authorization": f"Bearer {viewer_tok}"},
                )
                assert forbidden.status_code == 403

                users_resp = await client.get(
                    "/api/v1/auth/users",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                )
                assert users_resp.status_code == 200
                assert len(users_resp.json()) == 2

                # Empty database returns exact zeros/nulls (no fake metrics)
                empty_ov = await client.get(
                    "/api/v1/overview",
                    headers={"Authorization": f"Bearer {viewer_tok}"},
                )
                assert empty_ov.status_code == 200
                ov_data = empty_ov.json()
                assert ov_data["total_applications"] == 0
                assert ov_data["latest_verified_rto_seconds"] is None
                assert ov_data["application_readiness"] == []

                # Populate real app, contract, recovery point, drill, failing check, incident
                app_obj = Application(
                    name="gitea",
                    criticality="high",
                    source_namespace="gitea",
                )
                db.add(app_obj)
                await db.flush()
                comp = ApplicationComponent(
                    application_id=app_obj.id,
                    name="gitea",
                    component_type="application",
                    criticality="high",
                    namespace="gitea",
                )
                db.add(comp)
                contract = RecoveryContract(
                    application_id=app_obj.id,
                    name="gitea-c",
                    status="active",
                    active_version=1,
                )
                db.add(contract)
                await db.flush()
                cv = ContractVersion(
                    contract_id=contract.id,
                    version_number=1,
                    schema_version="2.0",
                    raw_yaml="contract_version: '2.0'",
                    content={"contract_version": "2.0"},
                    content_hash="sha256:abc",
                    approval_status="approved",
                )
                db.add(cv)
                rp = RecoveryPoint(
                    application_id=app_obj.id,
                    provider="velero",
                    backup_name="bkp-01",
                    storage_location="default",
                    backup_created_at=datetime.now(UTC),
                    status="Completed",
                    taint_status="PRE_INCIDENT_CANDIDATE",
                    last_drill_decision="REJECT",
                )
                db.add(rp)
                await db.flush()
                drill = RecoveryDrill(
                    application_id=app_obj.id,
                    contract_version_id=cv.id,
                    recovery_point_id=rp.id,
                    idempotency_key=f"idem-{uuid.uuid4().hex[:8]}",
                    target_namespace="recovery-drill-test",
                    status="completed",
                    decision="REJECT",
                    actual_rto_seconds=99,
                    actual_rpo_seconds=120,
                    completed_at=datetime.now(UTC),
                )
                db.add(drill)
                await db.flush()
                db.add(
                    ValidationResult(
                        drill_id=drill.id,
                        category="pvc_forensics",
                        validator_name="pvc_merkle_forensics",
                        outcome="FAIL",
                        failure_code="GIT_HOOK_MODIFIED",
                        mandatory=True,
                        findings={},
                        evidence_ref="k8s://recovery-drill-test/job/pvc",
                        executed_at=datetime.now(UTC),
                    )
                )
                db.add(
                    IncidentCase(
                        title="Suspicious Git Hook Activity",
                        category="persistence",
                        status="open",
                        timing_confidence="ESTIMATED",
                    )
                )
                await db.commit()

                pop_ov = await client.get(
                    "/api/v1/overview",
                    headers={"Authorization": f"Bearer {viewer_tok}"},
                )
                assert pop_ov.status_code == 200
                body = pop_ov.json()
                assert body["total_applications"] == 1
                assert body["approved_contract_versions"] == 1
                assert body["drills_by_decision"]["REJECT"] == 1
                assert body["critical_or_failed_findings"] == 1
                assert body["open_incidents"] == 1
                # Failed/REJECT drills must not be reported as Verified RTO/RPO
                assert body["latest_verified_rto_seconds"] is None
                assert body["application_readiness"][0]["latest_drill_decision"] == "REJECT"

                # Record a subsequent verified ACCEPT drill and confirm verified RTO updates
                accept_drill = RecoveryDrill(
                    application_id=app_obj.id,
                    contract_version_id=cv.id,
                    recovery_point_id=rp.id,
                    idempotency_key=f"idem-{uuid.uuid4().hex[:8]}",
                    target_namespace="recovery-drill-accept",
                    status="completed",
                    decision="ACCEPT",
                    actual_rto_seconds=88,
                    actual_rpo_seconds=60,
                    completed_at=datetime.now(UTC),
                )
                db.add(accept_drill)
                await db.commit()

                accepted_ov = await client.get(
                    "/api/v1/overview",
                    headers={"Authorization": f"Bearer {viewer_tok}"},
                )
                assert accepted_ov.status_code == 200
                assert accepted_ov.json()["latest_verified_rto_seconds"] == 88
                assert accepted_ov.json()["latest_verified_rpo_seconds"] == 60

                audit_resp = await client.get(
                    "/api/v1/audit-logs?action=auth.",
                    headers={"Authorization": f"Bearer {viewer_tok}"},
                )
                assert audit_resp.status_code == 200
                logs = audit_resp.json()
                assert len(logs) >= 2
                assert all(item["action"].startswith("auth.") for item in logs)
                assert any(item["user_email"] == "ov-admin@recoverygate.org" for item in logs)
        finally:
            app.dependency_overrides.clear()
    await engine.dispose()
