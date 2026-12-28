"""Security audit integration tests covering auth, RBAC, headers, config, and non-exposure."""
from __future__ import annotations

import base64
import json
import uuid
from collections.abc import AsyncGenerator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings
from app.core.database import Base, get_db
from app.core.security import create_access_token, hash_password
from app.evidence.report_signer import render_evidence_html
from app.main import app
from app.models.user import AuditLog, User


@pytest.mark.asyncio
async def test_unauthenticated_rbac_jwt_and_security_headers() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with session_factory() as db:
        viewer = User(
            email="sec-viewer@recoverygate.org",
            password_hash=hash_password("ViewerPass123!"),
            full_name="Audit Viewer",
            role="viewer",
            is_active=True,
        )
        operator = User(
            email="sec-operator@recoverygate.org",
            password_hash=hash_password("OperatorPass123!"),
            full_name="Audit Operator",
            role="operator",
            is_active=True,
        )
        sec_eng = User(
            email="sec-engineer@recoverygate.org",
            password_hash=hash_password("SecurityPass123!"),
            full_name="Audit SecEng",
            role="security_engineer",
            is_active=True,
        )
        inactive = User(
            email="sec-disabled@recoverygate.org",
            password_hash=hash_password("DisabledPass123!"),
            full_name="Disabled User",
            role="admin",
            is_active=False,
        )
        db.add_all([viewer, operator, sec_eng, inactive])
        await db.commit()

        async def override_db() -> AsyncGenerator[AsyncSession, None]:
            yield db

        app.dependency_overrides[get_db] = override_db
        try:
            async with AsyncClient(
                transport=ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                # 1. Public health check works + attaches hardening headers
                h_resp = await client.get("/health")
                assert h_resp.status_code == 200
                assert h_resp.headers["x-content-type-options"] == "nosniff"
                assert h_resp.headers["x-frame-options"] == "DENY"
                assert h_resp.headers["referrer-policy"] == "no-referrer"

                # 2. All protected endpoints reject anonymous requests (401)
                protected_paths = [
                    "/api/v1/overview",
                    "/api/v1/audit-logs",
                    "/api/v1/auth/me",
                    "/api/v1/auth/users",
                    "/api/v1/applications",
                    "/api/v1/contracts",
                    "/api/v1/recovery-points",
                    "/api/v1/drills",
                    "/api/v1/incidents",
                    "/api/v1/reports",
                    "/api/v1/network-containment/clusters/recovery/capabilities",
                ]
                for path in protected_paths:
                    r = await client.get(path)
                    assert r.status_code == 401, f"Expected 401 on {path}, got {r.status_code}"
                    assert r.headers.get("cache-control") == "no-store"

                # 3. Failed login audited + generic 401 + inactive user rejected
                bad_login = await client.post(
                    "/api/v1/auth/login",
                    json={"email": "sec-viewer@recoverygate.org", "password": "WrongPassword!"},
                )
                assert bad_login.status_code == 401

                disabled_login = await client.post(
                    "/api/v1/auth/login",
                    json={"email": "sec-disabled@recoverygate.org", "password": "DisabledPass123!"},
                )
                assert disabled_login.status_code == 401

                # Even a synthetically minted JWT for an inactive user must fail 401
                stale_tok = create_access_token(subject=str(inactive.id), role="admin")
                stale_me = await client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {stale_tok}"},
                )
                assert stale_me.status_code == 401

                # 4. Algorithm 'none' and tampered tokens must be rejected (401)
                alg_none_hdr = base64.urlsafe_b64encode(
                    json.dumps({"alg": "none", "typ": "JWT"}).encode()
                ).rstrip(b"=")
                alg_none_pld = base64.urlsafe_b64encode(
                    json.dumps({"sub": str(viewer.id), "role": "admin"}).encode()
                ).rstrip(b"=")
                alg_none_tok = f"{alg_none_hdr.decode()}.{alg_none_pld.decode()}."
                r_none = await client.get(
                    "/api/v1/auth/me",
                    headers={"Authorization": f"Bearer {alg_none_tok}"},
                )
                assert r_none.status_code == 401

                # 5. Cross-role RBAC enforcement (403)
                async def _login_tok(email: str, pw: str) -> str:
                    resp = await client.post(
                        "/api/v1/auth/login", json={"email": email, "password": pw}
                    )
                    assert resp.status_code == 200
                    return str(resp.json()["access_token"])

                v_tok = await _login_tok("sec-viewer@recoverygate.org", "ViewerPass123!")
                o_tok = await _login_tok("sec-operator@recoverygate.org", "OperatorPass123!")
                s_tok = await _login_tok("sec-engineer@recoverygate.org", "SecurityPass123!")

                # Viewer denied mutations & admin routes
                assert (
                    await client.post(
                        "/api/v1/incidents",
                        json={"title": "Test", "category": "other"},
                        headers={"Authorization": f"Bearer {v_tok}"},
                    )
                ).status_code == 403
                assert (
                    await client.get(
                        "/api/v1/auth/users",
                        headers={"Authorization": f"Bearer {v_tok}"},
                    )
                ).status_code == 403

                # Operator denied contract creation & admin user listing
                assert (
                    await client.post(
                        "/api/v1/contracts",
                        json={
                            "application_id": str(uuid.uuid4()),
                            "name": "c",
                            "raw_yaml": "x",
                        },
                        headers={"Authorization": f"Bearer {o_tok}"},
                    )
                ).status_code == 403
                assert (
                    await client.get(
                        "/api/v1/auth/users",
                        headers={"Authorization": f"Bearer {o_tok}"},
                    )
                ).status_code == 403

                # Security engineer denied drill enqueue & admin user listing
                assert (
                    await client.post(
                        "/api/v1/drills",
                        json={
                            "application_id": str(uuid.uuid4()),
                            "contract_version_id": str(uuid.uuid4()),
                            "recovery_point_id": str(uuid.uuid4()),
                        },
                        headers={"Authorization": f"Bearer {s_tok}"},
                    )
                ).status_code == 403
                assert (
                    await client.get(
                        "/api/v1/auth/users",
                        headers={"Authorization": f"Bearer {s_tok}"},
                    )
                ).status_code == 403

                # Confirm failed login was recorded in audit logs without leaking password
                logs = (
                    await db.execute(select(AuditLog).where(AuditLog.action == "auth.login_failed"))
                ).scalars().all()
                assert len(logs) >= 2
                serialized_logs = json.dumps([dict(x.context or {}) for x in logs])
                assert "WrongPassword!" not in serialized_logs
                assert "DisabledPass123!" not in serialized_logs
        finally:
            app.dependency_overrides.clear()
    await engine.dispose()


def test_production_secret_key_validation_and_html_xss_escaping() -> None:
    with pytest.raises(ValueError):
        Settings(API_ENV="production", SECRET_KEY="CHANGE_ME")
    with pytest.raises(ValueError):
        Settings(API_ENV="production", SECRET_KEY="change_me_to_a_long_random_string")
    with pytest.raises(ValueError):
        Settings(API_ENV="production", SECRET_KEY="short-secret")

    prod_ok = Settings(API_ENV="production", SECRET_KEY="R3c0v3ryG@t3-Pr0d-S3cr3t-K3y-2026!")
    assert len(prod_ok.SECRET_KEY) >= 32

    rendered = render_evidence_html(
        {
            "drill_id": "d-1",
            "decision": "REJECT",
            "decision_explanation": "<script>alert(1)</script>",
            "application": {"id": "a-1", "name": "<img src=x onerror=alert(1)>"},
            "validations": [
                {
                    "category": "security",
                    "validator_name": "xss_check",
                    "outcome": "FAIL",
                    "failure_code": "<script>evil()</script>",
                    "evidence_ref": "k8s://ns/pod",
                    "explanation": "<b>raw</b>",
                }
            ],
        },
        report_hash_sha256="sha256:0",
        signature_ed25519="sig",
        signer_key_id="recoverygate-evidence-v1",
    )
    assert "<script>" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered
