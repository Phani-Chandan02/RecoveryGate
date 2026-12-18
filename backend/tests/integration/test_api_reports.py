"""Integration tests for signed Evidence Reports listing, HTML/JSON download, and verify API."""
from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1.endpoints.reports import get_evidence_public_key_dep
from app.core.database import Base, get_db
from app.core.security import hash_password
from app.evidence.report_signer import sign_evidence_report
from app.main import app
from app.models.application import Application
from app.models.contract import ContractVersion, RecoveryContract
from app.models.evidence import EvidenceReport
from app.models.recovery import RecoveryDrill, RecoveryPoint
from app.models.user import User


@pytest.mark.asyncio
async def test_reports_list_download_and_verify_tamper_detection() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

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

    async with session_factory() as db:
        viewer = User(
            email="rep-viewer@recoverygate.org",
            password_hash=hash_password("StrongPass123!"),
            full_name="Report Viewer",
            role="viewer",
            is_active=True,
        )
        db.add(viewer)
        app_obj = Application(
            name="gitea",
            criticality="high",
            source_namespace="gitea",
        )
        db.add(app_obj)
        await db.flush()

        contract = RecoveryContract(application_id=app_obj.id, name="gitea-c", status="active")
        db.add(contract)
        await db.flush()

        cv = ContractVersion(
            contract_id=contract.id,
            version_number=1,
            schema_version="1.0",
            raw_yaml="contract_version: '1.0'",
            content={"contract_version": "1.0"},
            content_hash="sha256:0",
        )
        db.add(cv)
        rp = RecoveryPoint(
            application_id=app_obj.id,
            provider="velero",
            backup_name="bkp-1",
            storage_location="default",
            backup_created_at=datetime.now(UTC),
            status="Completed",
        )
        db.add(rp)
        await db.flush()

        drill = RecoveryDrill(
            application_id=app_obj.id,
            contract_version_id=cv.id,
            recovery_point_id=rp.id,
            idempotency_key=f"rep-{uuid.uuid4()}",
            target_namespace="recovery-drill-rep1",
            status="completed",
            decision="ACCEPT",
        )
        db.add(drill)
        await db.flush()

        report_json = {
            "report_version": "1.0",
            "drill_id": str(drill.id),
            "decision": "ACCEPT",
            "decision_explanation": "All checks passed",
            "application": {"id": str(app_obj.id), "name": "gitea"},
            "contract": {
                "contract_id": str(contract.id),
                "version_number": 1,
                "schema_version": "1.0",
            },
            "recovery_point": {"id": str(rp.id), "backup_name": "bkp-1"},
            "restore": {"velero_restore_name": "rg-1", "target_namespace_uid": "ns-1"},
            "timestamps": {
                "started_at": "2026-12-16T09:00:00Z",
                "completed_at": "2026-12-16T09:01:00Z",
            },
            "tool_versions": {"signing_algorithm": "Ed25519+SHA-256"},
            "metrics": {"restore_duration_seconds": 30, "total_rto_seconds": 60, "rpo_seconds": 60},
            "triggered_rules": ["RULE_ALL_MANDATORY_CHECKS_PASSED"],
            "validations": [],
        }
        bundle = sign_evidence_report(
            report_json,
            private_key_pem=priv_pem,
            signer_key_id="recoverygate-evidence-v1",
        )
        report = EvidenceReport(
            drill_id=drill.id,
            report_hash_sha256=bundle.report_hash_sha256,
            signature_ed25519=bundle.signature_ed25519,
            signer_key_id=bundle.signer_key_id,
            decision="ACCEPT",
            decision_explanation="All checks passed",
            json_report=report_json,
            generated_at=datetime.now(UTC),
        )
        db.add(report)
        await db.commit()

        async def override_db() -> AsyncGenerator[AsyncSession, None]:
            yield db

        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[get_evidence_public_key_dep] = lambda: pub_pem

        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            login = await client.post(
                "/api/v1/auth/login",
                json={"email": "rep-viewer@recoverygate.org", "password": "StrongPass123!"},
            )
            tok = login.json()["access_token"]
            headers = {"Authorization": f"Bearer {tok}"}

            listed = await client.get("/api/v1/reports", headers=headers)
            assert listed.status_code == 200
            assert len(listed.json()) == 1

            json_dl = await client.get(f"/api/v1/reports/{report.id}", headers=headers)
            assert json_dl.status_code == 200
            assert json_dl.json()["decision"] == "ACCEPT"

            html_dl = await client.get(f"/api/v1/reports/{report.id}?format=html", headers=headers)
            assert html_dl.status_code == 200
            assert "RecoveryGate Recovery Assurance Evidence Report" in html_dl.text

            verified = await client.post(f"/api/v1/reports/{report.id}/verify", headers=headers)
            assert verified.status_code == 200
            assert verified.json()["verified"] is True

            # Tamper stored JSON report directly in DB -> verification fails cleanly
            report.json_report = {**report_json, "decision": "REJECT"}
            await db.commit()

            tampered = await client.post(f"/api/v1/reports/{report.id}/verify", headers=headers)
            assert tampered.status_code == 200
            assert tampered.json()["verified"] is False
            assert tampered.json()["hash_valid"] is False

        app.dependency_overrides.clear()
    await engine.dispose()
