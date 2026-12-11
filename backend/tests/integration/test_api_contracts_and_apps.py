"""Integration tests for Auth, Applications, Dependency Graph, and Contract History APIs."""
from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.contracts.contract_attestation import PublicKeyRegistry, sign_canonical_bytes
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.main import app
from app.models.user import AuditLog, User
from app.services import contract_service

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with session_factory() as session:
        yield session

    await engine.dispose()


@pytest.fixture
async def api_client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        yield client
    app.dependency_overrides.clear()


async def _seed_user_and_token(
    client: AsyncClient,
    db_session: AsyncSession,
    *,
    email: str,
    role: str,
) -> str:
    user = User(
        email=email,
        password_hash=hash_password("StrongTestPass123!"),
        full_name=f"Test {role}",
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
async def test_applications_dependency_graph_and_rbac(
    api_client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    viewer_tok = await _seed_user_and_token(
        api_client, db_session, email="viewer@recoverygate.org", role="viewer"
    )
    op_tok = await _seed_user_and_token(
        api_client, db_session, email="operator@recoverygate.org", role="operator"
    )

    app_payload = {
        "name": "gitea-platform",
        "criticality": "high",
        "source_namespace": "gitea",
        "description": "Gitea Git platform",
        "components": [
            {
                "name": "postgres",
                "component_type": "database",
                "criticality": "critical",
                "namespace": "gitea",
                "image_reference": "postgres:16-alpine",
            },
            {
                "name": "gitea",
                "component_type": "application",
                "criticality": "high",
                "namespace": "gitea",
                "image_reference": "gitea/gitea:1.21",
            },
        ],
    }

    # Viewer cannot create applications
    denied = await api_client.post(
        "/api/v1/applications",
        json=app_payload,
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert denied.status_code == 403

    # Operator creates application
    created = await api_client.post(
        "/api/v1/applications",
        json=app_payload,
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert created.status_code == 201
    app_id = created.json()["id"]

    # Add edge: gitea --DEPENDS_ON--> postgres
    edge = await api_client.post(
        f"/api/v1/applications/{app_id}/dependencies",
        json={
            "from_component_name": "gitea",
            "to_component_name": "postgres",
            "dependency_type": "DEPENDS_ON",
        },
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert edge.status_code == 201

    # Reverse cycle edge must be rejected with 422
    cycle = await api_client.post(
        f"/api/v1/applications/{app_id}/dependencies",
        json={
            "from_component_name": "postgres",
            "to_component_name": "gitea",
            "dependency_type": "DEPENDS_ON",
        },
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert cycle.status_code == 422

    graph = await api_client.get(
        f"/api/v1/applications/{app_id}/dependency-graph",
        headers={"Authorization": f"Bearer {viewer_tok}"},
    )
    assert graph.status_code == 200
    assert graph.json()["recommended_recovery_order"] == ["postgres", "gitea"]


@pytest.mark.asyncio
async def test_contract_validation_history_signing_and_revocation(
    api_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sec_tok = await _seed_user_and_token(
        api_client, db_session, email="sec@recoverygate.org", role="security_engineer"
    )
    op_tok = await _seed_user_and_token(
        api_client, db_session, email="op@recoverygate.org", role="operator"
    )

    # Create application first
    app_resp = await api_client.post(
        "/api/v1/applications",
        json={
            "name": "gitea-platform",
            "criticality": "high",
            "source_namespace": "gitea",
        },
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    app_id = app_resp.json()["id"]

    # Validate invalid contract YAML
    invalid_val = await api_client.post(
        "/api/v1/contracts/validate",
        json={"raw_yaml": "contract_version: '1.0'\napplication:\n  name: ''\n"},
        headers={"Authorization": f"Bearer {op_tok}"},
    )
    assert invalid_val.status_code == 200
    assert invalid_val.json()["valid"] is False
    assert len(invalid_val.json()["errors"]) >= 1

    # Validate and store v1 contract
    v1_yaml = (REPO_ROOT / "contracts" / "examples" / "gitea-contract-v1.yaml").read_text(
        encoding="utf-8"
    )
    v2_yaml = (REPO_ROOT / "contracts" / "examples" / "gitea-contract-v2.yaml").read_text(
        encoding="utf-8"
    )

    c1 = await api_client.post(
        "/api/v1/contracts",
        json={"application_id": app_id, "name": "gitea-recovery", "raw_yaml": v1_yaml},
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert c1.status_code == 201
    contract_id = c1.json()["id"]
    assert len(c1.json()["versions"]) == 1

    # Append v2 preserving v1 history
    c2 = await api_client.post(
        "/api/v1/contracts",
        json={"application_id": app_id, "name": "gitea-recovery", "raw_yaml": v2_yaml},
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert c2.status_code == 201
    versions = c2.json()["versions"]
    assert [v["version_number"] for v in versions] == [1, 2]

    # Export canonical bytes for v2 and sign with ephemeral Ed25519 key
    canon = await api_client.post(
        f"/api/v1/contracts/{contract_id}/versions/2/canonical",
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert canon.status_code == 200
    canonical_bytes = canon.json()["canonical_payload_utf8"].encode("utf-8")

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
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-contract-v1", pub_pem)
    monkeypatch.setattr(contract_service, "load_trusted_contract_keys", lambda: registry)

    # Reject bad signature
    bad_approve = await api_client.post(
        f"/api/v1/contracts/{contract_id}/versions/2/approve",
        json={"signer_key_id": "recoverygate-contract-v1", "signature_b64": "aW52YWxpZA=="},
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert bad_approve.status_code == 422

    # Approve with valid signature
    valid_sig = sign_canonical_bytes(canonical_bytes, priv_pem)
    approved = await api_client.post(
        f"/api/v1/contracts/{contract_id}/versions/2/approve",
        json={"signer_key_id": "recoverygate-contract-v1", "signature_b64": valid_sig},
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "approved"

    # Revoke v2
    revoked = await api_client.post(
        f"/api/v1/contracts/{contract_id}/versions/2/revoke",
        json={"reason": "Key rotation test"},
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["is_revoked"] is True

    # Confirm audit logs were recorded
    logs = (await db_session.execute(select(AuditLog))).scalars().all()
    actions = {entry.action for entry in logs}
    assert "contract.version.create" in actions
    assert "contract.version.approve" in actions
    assert "contract.version.revoke" in actions
