"""Integration tests for Incidents, Blast Radius, Recovery Planning, and RP Approval APIs."""
from __future__ import annotations

import json
import subprocess
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1.endpoints.incidents import get_source_k8s_client_dep
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.recovery import RecoveryPoint
from app.models.user import AuditLog, User
from app.validation.base import K8sClusterClient


async def _seed_user_token(
    client: AsyncClient, db: AsyncSession, *, email: str, role: str
) -> str:
    db.add(
        User(
            email=email,
            password_hash=hash_password("StrongTestPass123!"),
            full_name=f"Inc {role}",
            role=role,
            is_active=True,
        )
    )
    await db.commit()
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "StrongTestPass123!"},
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


@pytest.mark.asyncio
async def test_incident_workspace_blast_radius_plan_and_rp_approval(tmp_path: Path) -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    kc = tmp_path / "src.yaml"
    kc.write_text("kc", encoding="utf-8")
    k8s_state: dict[str, Any] = {
        "pods": {
            "items": [
                {
                    "metadata": {"name": "gitea-0", "labels": {"app": "gitea"}},
                    "spec": {
                        "serviceAccountName": "gitea-sa",
                        "volumes": [
                            {"name": "db-sec", "secret": {"secretName": "gitea-postgresql"}}
                        ],
                        "containers": [{"name": "gitea", "env": []}],
                    },
                }
            ]
        },
        "services": {"items": [{"metadata": {"name": "gitea-http"}}]},
        "rolebindings": {"items": []},
        "clusterrolebindings": {"items": []},
    }
    fake_k8s = K8sClusterClient(
        str(kc),
        kubectl_binary="kubectl",
        runner=lambda c, _s, _t: subprocess.CompletedProcess(
            c, 0, json.dumps(k8s_state[c[c.index("get") + 1]]), ""
        ),
    )

    async with session_factory() as db:
        async def override_db() -> AsyncGenerator[AsyncSession, None]:
            yield db

        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[get_source_k8s_client_dep] = lambda: fake_k8s

        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            viewer_tok = await _seed_user_token(
                client, db, email="inc-v@rg.org", role="viewer"
            )
            op_tok = await _seed_user_token(
                client, db, email="inc-op@rg.org", role="operator"
            )
            sec_tok = await _seed_user_token(
                client, db, email="inc-sec@rg.org", role="security_engineer"
            )

            # 1. Register Gitea app with postgres + gitea components and DEPENDS_ON edge
            app_resp = await client.post(
                "/api/v1/applications",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "name": "gitea-platform",
                    "criticality": "critical",
                    "source_namespace": "gitea",
                    "components": [
                        {
                            "name": "gitea",
                            "component_type": "application",
                            "criticality": "high",
                            "namespace": "gitea",
                        },
                        {
                            "name": "gitea-postgresql",
                            "component_type": "database",
                            "criticality": "critical",
                            "namespace": "gitea",
                        },
                    ],
                },
            )
            assert app_resp.status_code == 201
            app_data = app_resp.json()
            app_id = uuid.UUID(app_data["id"])
            comp_by_name = {c["name"]: c["id"] for c in app_data["components"]}

            dep_resp = await client.post(
                f"/api/v1/applications/{app_id}/dependencies",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "from_component_name": "gitea",
                    "to_component_name": "gitea-postgresql",
                    "dependency_type": "DEPENDS_ON",
                },
            )
            assert dep_resp.status_code == 201

            # Seed pre-incident (ACCEPT) and post-compromise recovery points
            now = datetime.now(UTC)
            rp_pre = RecoveryPoint(
                application_id=app_id,
                provider="velero",
                backup_name="gitea-pre-clean",
                storage_location="default",
                backup_created_at=now - timedelta(hours=3),
                status="Completed",
                last_drill_decision="ACCEPT",
            )
            rp_post = RecoveryPoint(
                application_id=app_id,
                provider="velero",
                backup_name="gitea-post-suspect",
                storage_location="default",
                backup_created_at=now - timedelta(minutes=10),
                status="Completed",
                last_drill_decision="ACCEPT",
            )
            db.add_all([rp_pre, rp_post])
            await db.commit()

            # 2. RBAC & validation guards on incident creation
            denied = await client.post(
                "/api/v1/incidents",
                headers={"Authorization": f"Bearer {viewer_tok}"},
                json={"title": "Test", "category": "ransomware"},
            )
            assert denied.status_code == 403

            bad_window = await client.post(
                "/api/v1/incidents",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "title": "Bad Window",
                    "category": "compromise",
                    "earliest_compromise_at": now.isoformat(),
                    "compromise_window_end": (now - timedelta(hours=1)).isoformat(),
                    "timing_confidence": "ESTIMATED",
                },
            )
            assert bad_window.status_code == 422

            # 3. Create Incident & mark Gitea compromised
            compromise_at = now - timedelta(hours=1)
            inc_resp = await client.post(
                "/api/v1/incidents",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "title": "Suspected Gitea Token Compromise",
                    "category": "credential_compromise",
                    "earliest_compromise_at": compromise_at.isoformat(),
                    "compromise_window_end": now.isoformat(),
                    "timing_confidence": "ESTIMATED",
                    "affected_components": [
                        {
                            "component_id": comp_by_name["gitea"],
                            "compromise_status": "compromised",
                            "notes": "Suspicious deploy key created after breach window",
                        }
                    ],
                },
            )
            assert inc_resp.status_code == 201
            inc_id = inc_resp.json()["id"]

            # Inspect incident detail and list
            inc_list = await client.get(
                "/api/v1/incidents", headers={"Authorization": f"Bearer {viewer_tok}"}
            )
            assert inc_list.status_code == 200 and len(inc_list.json()) == 1

            inc_detail = await client.get(
                f"/api/v1/incidents/{inc_id}",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert inc_detail.status_code == 200
            taint_by_name = {
                t["backup_name"]: t["taint_status"]
                for t in inc_detail.json()["tainted_recovery_points"]
            }
            assert taint_by_name["gitea-pre-clean"] == "PRE_INCIDENT_CANDIDATE"
            assert taint_by_name["gitea-post-suspect"] == "TAINTED_CANDIDATE"

            # 4. Update affected components (add postgres as suspected) & check blast radius
            upd = await client.post(
                f"/api/v1/incidents/{inc_id}/affected-components",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "components": [
                        {
                            "component_id": comp_by_name["gitea-postgresql"],
                            "compromise_status": "suspected",
                            "notes": "Database accessed via gitea secret",
                        }
                    ]
                },
            )
            assert upd.status_code == 200
            assert len(upd.json()["affected_components"]) == 2

            blast = await client.get(
                f"/api/v1/incidents/{inc_id}/blast-radius?discover_cluster=true",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            )
            assert blast.status_code == 200
            blast_json = blast.json()
            assert blast_json["graph_snapshot_hash"].startswith("sha256:")
            assert any(
                s["secret_name"] == "gitea-postgresql" for s in blast_json["secrets_to_rotate"]
            )

            # 5. Generate explainable recovery plan
            plan_resp = await client.post(
                f"/api/v1/incidents/{inc_id}/recovery-plan?discover_cluster=true",
                headers={"Authorization": f"Bearer {op_tok}"},
            )
            assert plan_resp.status_code == 201
            plan_json = plan_resp.json()
            restore_steps = [
                s
                for s in plan_json["ordered_steps"]
                if s["phase"] in ("restore", "clean_room_restore")
            ]
            assert [s["component_name"] for s in restore_steps] == [
                "gitea-postgresql",
                "gitea",
            ]
            assert restore_steps[0]["recommended_backup_name"] == "gitea-pre-clean"
            assert len(plan_json["quarantine_actions"]) >= 2

            # 6. Explicit recovery point approval requires security_engineer/admin (not operator)
            op_approve_denied = await client.post(
                f"/api/v1/recovery-points/{rp_post.id}/approve",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"reason": "Should fail RBAC"},
            )
            assert op_approve_denied.status_code == 403

            approved = await client.post(
                f"/api/v1/recovery-points/{rp_post.id}/approve",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={"reason": "Clean-room PVC forensics confirmed zero web-shells"},
            )
            assert approved.status_code == 200
            assert approved.json()["taint_status"] == "APPROVED_FOR_RECOVERY"

            logs = (await db.execute(select(AuditLog))).scalars().all()
            actions = {entry.action for entry in logs}
            assert "incident_created" in actions
            assert "incident_affected_components_updated" in actions
            assert "recovery_plan_generated" in actions
            assert "recovery_point_approved" in actions

        app.dependency_overrides.clear()
    await engine.dispose()
