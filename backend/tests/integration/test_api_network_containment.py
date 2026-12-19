"""Integration tests for Add-On 3 Network Containment & CNI Capabilities REST APIs."""
from __future__ import annotations

import json
import subprocess
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1.endpoints import network_containment
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.user import User
from app.security.containment_prober import (
    CniStatusReport,
    ContainmentProbeSuiteResult,
    ProbeResultRecord,
)
from app.validation.base import K8sClusterClient


async def _login(client: AsyncClient, email: str, password: str) -> str:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


@pytest.mark.asyncio
async def test_network_containment_capabilities_and_probe_endpoints(tmp_path: Path) -> None:
    db_file = tmp_path / "net_containment.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with session_factory() as seed_db:
        seed_db.add_all(
            [
                User(
                    email="op@recoverygate.org",
                    password_hash=hash_password("OpPass123!"),
                    full_name="Drill Operator",
                    role="operator",
                    is_active=True,
                ),
                User(
                    email="view@recoverygate.org",
                    password_hash=hash_password("ViewPass123!"),
                    full_name="ReadOnly Viewer",
                    role="viewer",
                    is_active=True,
                ),
            ]
        )
        await seed_db.commit()

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            yield session

    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")

    def k8s_runner(cmd: list[str], _s: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        if res == "pods":
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps(
                    {
                        "items": [
                            {
                                "metadata": {"name": "kindnet-abc"},
                                "spec": {
                                    "containers": [
                                        {"image": "docker.io/kindest/kindnetd:v20260820-69b56db7"}
                                    ]
                                },
                            }
                        ]
                    }
                ),
                "",
            )
        if res == "daemonsets":
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"items": [{"metadata": {"name": "kindnet"}}]}), ""
            )
        if res == "nodes":
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": [{}, {}]}), "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": []}), "")

    mock_rec = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=k8s_runner)

    def fake_probe_runner(
        _c: K8sClusterClient, _ns: str, _doc: object
    ) -> ContainmentProbeSuiteResult:
        return ContainmentProbeSuiteResult(
            cni_report=CniStatusReport(
                cni_name="kindnet",
                cni_version="v20260820-69b56db7",
                enforcement_supported=False,
                allowed_by_contract=False,
                cni_pods=["kindnet-abc"],
                daemonset_names=["kindnet"],
                node_count=2,
                explanation="kindnet does not enforce NetworkPolicy rules",
            ),
            probes=[
                ProbeResultRecord(
                    probe_id="A",
                    name="lateral_isolation",
                    outcome="FAIL",
                    failure_code="LATERAL_ACCESS_ALLOWED",
                    positive_control_passed=True,
                    target="lateral-target.prod-sim.svc.cluster.local:8080",
                    explanation="Lateral probe succeeded under kindnet",
                )
            ],
            duration_seconds=1.5,
        )

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[network_containment.get_containment_k8s_client_dep] = lambda: mock_rec
    app.dependency_overrides[network_containment.get_containment_probe_runner_dep] = (
        lambda: fake_probe_runner
    )

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            op_tok = await _login(client, "op@recoverygate.org", "OpPass123!")
            view_tok = await _login(client, "view@recoverygate.org", "ViewPass123!")

            # CNI capability inspection
            cap_resp = await client.get(
                "/api/v1/network-containment/clusters/recovery/capabilities",
                headers={"Authorization": f"Bearer {view_tok}"},
            )
            assert cap_resp.status_code == 200
            cap = cap_resp.json()
            assert cap["cni_name"] == "kindnet"
            assert cap["enforcement_supported"] is False
            assert cap["node_count"] == 2

            # Register application
            app_resp = await client.post(
                "/api/v1/applications",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "name": "gitea-nettest",
                    "criticality": "high",
                    "source_namespace": "gitea",
                    "components": [],
                },
            )
            assert app_resp.status_code == 201
            app_id = app_resp.json()["id"]

            # RBAC: viewer denied active probing
            view_deny = await client.post(
                f"/api/v1/applications/{app_id}/network-containment/probe",
                headers={"Authorization": f"Bearer {view_tok}"},
                json={"target_namespace": "recovery-drill-1"},
            )
            assert view_deny.status_code == 403

            # Safety guard: source namespace rejected with 422
            src_deny = await client.post(
                f"/api/v1/applications/{app_id}/network-containment/probe",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"target_namespace": "gitea"},
            )
            assert src_deny.status_code == 422

            # Active probe executes cleanly & exposes real non-enforcement honestly
            probe_resp = await client.post(
                f"/api/v1/applications/{app_id}/network-containment/probe",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"target_namespace": "recovery-drill-1"},
            )
            assert probe_resp.status_code == 200
            pr = probe_resp.json()
            assert pr["outcome"] == "FAIL"
            assert pr["failure_code"] == "NETWORK_POLICY_NOT_ENFORCED"
            assert pr["cni"]["cni_name"] == "kindnet"
            assert pr["probes"][0]["positive_control_passed"] is True
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()
