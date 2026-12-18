"""Integration tests for Add-On 1 PVC Forensics REST endpoints and worker pipeline."""
from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1.endpoints import pvc_baselines
from app.contracts.contract_attestation import PublicKeyRegistry, sign_canonical_bytes
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.user import User
from app.security.pvc_forensics import ENTRY_PREFIX, FIELD_SEP
from app.validation.base import K8sClusterClient


async def _login(client: AsyncClient, email: str, password: str) -> str:
    resp = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def _gen_ed25519_pair() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    return (
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


@pytest.mark.asyncio
async def test_pvc_baseline_api_rbac_cluster_capture_and_ed25519_approval(tmp_path: Path) -> None:
    db_file = tmp_path / "pvc_baselines.db"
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

    priv_pem, pub_pem = _gen_ed25519_pair()
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-pvc-baseline-v1", pub_pem)

    kc = tmp_path / "rec-kc.yaml"
    kc.write_text("r", encoding="utf-8")
    hook_sha = hashlib.sha256(b"clean-hook").hexdigest()
    job_logs = FIELD_SEP.join(
        [
            ENTRY_PREFIX,
            "F",
            "755 1000 1000 10",
            hook_sha,
            "2321",
            "git/demo.git/hooks/post-receive",
        ]
    )

    def k8s_runner(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": []}), "")
        if "apply" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdin_text or "{}", "")
        if "wait" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "condition met", "")
        if "logs" in cmd:
            return subprocess.CompletedProcess(cmd, 0, job_logs, "")
        if "delete" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected")

    mock_rec_client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=k8s_runner)

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[pvc_baselines.get_recovery_k8s_client_dep] = lambda: mock_rec_client
    app.dependency_overrides[pvc_baselines.get_baseline_key_registry_dep] = lambda: registry

    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            sec_tok = await _login(client, "sec@recoverygate.org", "SecPass123!")
            op_tok = await _login(client, "op@recoverygate.org", "OpPass123!")
            view_tok = await _login(client, "view@recoverygate.org", "ViewPass123!")

            app_resp = await client.post(
                "/api/v1/applications",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "name": "gitea-forensics",
                    "criticality": "high",
                    "source_namespace": "gitea",
                    "components": [],
                },
            )
            assert app_resp.status_code == 201
            app_id = app_resp.json()["id"]

            # RBAC: operator cannot create PVC baseline
            rbac_deny = await client.post(
                f"/api/v1/applications/{app_id}/pvc-baselines",
                headers={"Authorization": f"Bearer {op_tok}"},
                json={
                    "policy_id": "gitea-data-v1",
                    "pvc_name": "gitea-shared-storage",
                    "entries": [],
                },
            )
            assert rbac_deny.status_code == 403

            # Safety guard: capturing from source namespace must be rejected with 422
            src_deny = await client.post(
                f"/api/v1/applications/{app_id}/pvc-baselines",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={
                    "policy_id": "gitea-data-v1",
                    "pvc_name": "gitea-shared-storage",
                    "capture_from_cluster": True,
                    "inspection_namespace": "gitea",
                },
            )
            assert src_deny.status_code == 422

            # Cleanroom capture succeeds from disposable namespace
            create_resp = await client.post(
                f"/api/v1/applications/{app_id}/pvc-baselines",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={
                    "policy_id": "gitea-data-v1",
                    "pvc_name": "gitea-shared-storage",
                    "capture_from_cluster": True,
                    "inspection_namespace": "recovery-drill-baseline-01",
                    "excluded_paths": [".velero/**"],
                },
            )
            assert create_resp.status_code == 201
            baseline: dict[str, Any] = create_resp.json()
            baseline_id = baseline["id"]
            assert baseline["approval_status"] == "pending"
            assert baseline["merkle_root"].startswith("sha256:")
            assert baseline["manifest_hash"].startswith("sha256:")

            # Canonical payload export for offline signing
            canon_resp = await client.post(
                f"/api/v1/pvc-baselines/{baseline_id}/canonical",
                headers={"Authorization": f"Bearer {sec_tok}"},
            )
            assert canon_resp.status_code == 200
            canon = canon_resp.json()
            assert canon["manifest_hash"] == baseline["manifest_hash"]

            # Bad signature rejected
            bad_approve = await client.post(
                f"/api/v1/pvc-baselines/{baseline_id}/approve",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={
                    "signer_key_id": "recoverygate-pvc-baseline-v1",
                    "signature_b64": "aW52YWxpZA==",
                },
            )
            assert bad_approve.status_code == 422

            # Valid detached Ed25519 signature approves baseline
            sig_b64 = sign_canonical_bytes(
                canon["canonical_payload_utf8"].encode("utf-8"),
                priv_pem,
            )
            approve_resp = await client.post(
                f"/api/v1/pvc-baselines/{baseline_id}/approve",
                headers={"Authorization": f"Bearer {sec_tok}"},
                json={
                    "signer_key_id": "recoverygate-pvc-baseline-v1",
                    "signature_b64": sig_b64,
                },
            )
            assert approve_resp.status_code == 200
            assert approve_resp.json()["approval_status"] == "approved"

            # Viewer can list and inspect baseline
            list_resp = await client.get(
                f"/api/v1/applications/{app_id}/pvc-baselines",
                headers={"Authorization": f"Bearer {view_tok}"},
            )
            assert list_resp.status_code == 200 and len(list_resp.json()) == 1

            get_resp = await client.get(
                f"/api/v1/pvc-baselines/{baseline_id}",
                headers={"Authorization": f"Bearer {view_tok}"},
            )
            assert get_resp.status_code == 200 and get_resp.json()["version"] == 1
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()
