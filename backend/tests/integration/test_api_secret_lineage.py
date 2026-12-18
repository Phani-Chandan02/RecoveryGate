"""Integration tests for Add-On 4 Secret Lineage REST endpoints."""
from __future__ import annotations

import base64
import json
import subprocess
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1.endpoints import secret_lineage
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.user import User
from app.validation.base import K8sClusterClient


async def _login(client: AsyncClient, email: str, password: str) -> str:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


@pytest.mark.asyncio
async def test_secret_lineage_sync_rbac_no_plaintext_and_rotation_approval(tmp_path: Path) -> None:
    db_file = tmp_path / "secret_lineage.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with session_factory() as seed_db:
        seed_db.add_all(
            [
                User(
                    email="sec@recoverygate.org",
                    password_hash=hash_password("SecPass123!"),
                    full_name="Security Engineer",
                    role="security_engineer",
                    is_active=True,
                ),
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

    kc = tmp_path / "src.yaml"
    kc.write_text("s", encoding="utf-8")
    current_secret_pw = {"pw": "LiveSecretPassword_NeverExpose!"}

    def k8s_runner(cmd: list[str], _s: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        if res == "secrets":
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps(
                    {
                        "items": [
                            {
                                "metadata": {"name": "gitea-db", "uid": "uid-db-1"},
                                "type": "Opaque",
                                "data": {
                                    "password": _b64(current_secret_pw["pw"]),
                                    "username": _b64("gitea"),
                                },
                            },
                            {
                                "metadata": {"name": "helm-meta", "uid": "uid-helm"},
                                "type": "helm.sh/release.v1",
                                "data": {"release": _b64("ignored")},
                            },
                        ]
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": []}), "")

    mock_src = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=k8s_runner)
    hmac_key = (b"integration-hmac-key-do-not-leak-01", "recoverygate-fingerprint-key-v1")

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[secret_lineage.get_source_secret_k8s_client_dep] = lambda: mock_src
    app.dependency_overrides[secret_lineage.get_hmac_key_material_dep] = lambda: hmac_key

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            sec_tok = await _login(client, "sec@recoverygate.org", "SecPass123!")
            op_tok = await _login(client, "op@recoverygate.org", "OpPass123!")
            view_tok = await _login(client, "view@recoverygate.org", "ViewPass123!")

            app_resp = await client.post(
                "/api/v1/applications",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "name": "gitea-secrets",
                    "criticality": "high",
                    "source_namespace": "gitea",
                    "components": [],
                },
            )
            assert app_resp.status_code == 201
            app_id = app_resp.json()["id"]

            # RBAC: operator cannot sync fingerprints
            deny = await client.post(
                f"/api/v1/applications/{app_id}/secret-fingerprints/sync",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={"cluster_id": "kind-recoverygate-source"},
            )
            assert deny.status_code == 403

            # Sync computes HMAC-SHA256 in memory and persists safe metadata only
            sync_resp = await client.post(
                f"/api/v1/applications/{app_id}/secret-fingerprints/sync",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={"cluster_id": "kind-recoverygate-source"},
            )
            assert sync_resp.status_code == 200
            rows: list[dict[str, Any]] = sync_resp.json()
            assert len(rows) == 1
            assert rows[0]["secret_name"] == "gitea-db"
            assert rows[0]["fingerprint_hmac"].startswith("hmac-sha256:")
            assert rows[0]["rotation_status"] == "baseline"
            assert rows[0]["key_names"] == ["password", "username"]
            dumped = json.dumps(rows)
            assert "LiveSecretPassword_NeverExpose!" not in dumped
            assert "integration-hmac-key-do-not-leak-01" not in dumped

            fp_id = rows[0]["id"]

            # Rotate secret value in source cluster and re-sync -> flagged unapproved
            current_secret_pw["pw"] = "RotatedSecretValue_2026!"
            resync = await client.post(
                f"/api/v1/applications/{app_id}/secret-fingerprints/sync",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={"cluster_id": "kind-recoverygate-source"},
            )
            assert resync.status_code == 200
            assert resync.json()[0]["rotation_status"] == "unapproved"

            # Security Engineer approves the planned rotation
            app_rot = await client.post(
                f"/api/v1/secret-fingerprints/{fp_id}/approve-rotation",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={"reason": "Scheduled quarterly database credential rotation"},
            )
            assert app_rot.status_code == 200
            assert app_rot.json()["rotation_status"] == "approved"

            # Viewer lists lineage metadata cleanly
            list_resp = await client.get(
                f"/api/v1/applications/{app_id}/secret-fingerprints",
                headers={"Authorization": f"Bearer {view_tok}"},
            )
            assert list_resp.status_code == 200 and len(list_resp.json()) == 1
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()
