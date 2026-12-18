"""Evidence report assembly, SHA-256 + Ed25519 signing, persistence, and verification."""
from __future__ import annotations

import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.contracts.contract_engine import DecisionOutcome
from app.core.config import settings
from app.evidence.report_signer import (
    load_evidence_public_key,
    load_evidence_signing_private_key,
    render_evidence_html,
    sign_evidence_report,
    verify_evidence_report,
)
from app.models.application import Application
from app.models.contract import ContractVersion
from app.models.evidence import EvidenceReport
from app.models.recovery import RecoveryDrill, RecoveryMetric, RecoveryPoint, ValidationResult
from app.models.user import AuditLog
from app.recovery.velero_provider import default_kubectl_binary, resolve_binary
from app.schemas.evidence import EvidenceReportVerifyResponse
from app.services.audit_service import record_audit_log


def collect_tool_versions() -> dict[str, str]:
    """Record availability of core infrastructure & security tooling without secrets."""
    local_appdata = Path.home() / "AppData" / "Local" / "Programs"
    velero_bin = resolve_binary(
        settings.VELERO_BINARY, [local_appdata / "velero" / "velero.exe"]
    )
    return {
        "kubectl": Path(default_kubectl_binary()).name,
        "velero": Path(velero_bin).name,
        "trivy": settings.TRIVY_BINARY if shutil.which(settings.TRIVY_BINARY) else "unavailable",
        "cosign": settings.COSIGN_BINARY if shutil.which(settings.COSIGN_BINARY) else "unavailable",
        "signing_algorithm": "Ed25519+SHA-256",
    }


def _extract_adversarial_summary(validations: list[ValidationResult]) -> dict[str, Any]:
    """Assemble structured Part X adversarial findings summary without secret values."""
    by_name = {v.validator_name: v for v in validations}

    def _entry(name: str) -> dict[str, Any] | None:
        row = by_name.get(name)
        if row is None:
            return None
        return {
            "outcome": row.outcome,
            "failure_code": row.failure_code,
            "evidence_ref": row.evidence_ref,
            "findings": dict(row.findings or {}),
        }

    return {
        "contract_signature": _entry("contract_signature"),
        "anti_replay_challenge": _entry("anti_replay_challenge"),
        "pvc_forensics": _entry("pvc_merkle_forensics"),
        "secret_lineage": _entry("hmac_secret_and_tls_lineage"),
        "network_containment": _entry("active_containment_probes"),
        "blast_radius": _entry("blast_radius_graph_audit"),
    }


def build_json_report_payload(
    *,
    drill: RecoveryDrill,
    app: Application,
    contract_version: ContractVersion,
    recovery_point: RecoveryPoint,
    validations: list[ValidationResult],
    metric: RecoveryMetric | None,
    decision_outcome: DecisionOutcome,
    recovery_order: list[str],
    tool_versions: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Assemble full structured EvidenceReport JSON payload per Part H.5 specification."""
    return {
        "report_version": "1.0",
        "drill_id": str(drill.id),
        "application": {
            "id": str(app.id),
            "name": app.name,
            "criticality": app.criticality,
            "source_namespace": app.source_namespace,
        },
        "contract": {
            "contract_id": str(contract_version.contract_id),
            "contract_version_id": str(contract_version.id),
            "version_number": contract_version.version_number,
            "schema_version": contract_version.schema_version,
            "content_hash": contract_version.content_hash,
            "signer_key_id": contract_version.signer_key_id,
            "approval_status": contract_version.approval_status,
            "is_revoked": contract_version.is_revoked,
        },
        "recovery_point": {
            "id": str(recovery_point.id),
            "provider": recovery_point.provider,
            "backup_name": recovery_point.backup_name,
            "backup_uid": recovery_point.backup_uid,
            "storage_location": recovery_point.storage_location,
            "backup_created_at": recovery_point.backup_created_at.isoformat(),
            "status": recovery_point.status,
            "taint_status": recovery_point.taint_status,
        },
        "restore": {
            "target_cluster_id": settings.RECOVERY_CLUSTER_ID,
            "target_namespace": drill.target_namespace,
            "target_namespace_uid": drill.target_namespace_uid,
            "velero_restore_name": drill.velero_restore_name,
            "velero_restore_uid": drill.velero_restore_uid,
            "recovery_order": recovery_order,
        },
        "timestamps": {
            "created_at": drill.created_at.isoformat(),
            "started_at": drill.started_at.isoformat() if drill.started_at else None,
            "completed_at": drill.completed_at.isoformat() if drill.completed_at else None,
        },
        "tool_versions": tool_versions or collect_tool_versions(),
        "decision": decision_outcome.decision,
        "decision_explanation": decision_outcome.explanation,
        "triggered_rules": list(decision_outcome.triggered_rules),
        "summary_counts": {
            "passed": decision_outcome.passed_count,
            "failed": decision_outcome.failed_count,
            "unknown": decision_outcome.unknown_count,
            "error": decision_outcome.error_count,
            "skipped": decision_outcome.skipped_count,
        },
        "metrics": (
            {
                "restore_duration_seconds": metric.restore_duration_seconds,
                "validation_duration_seconds": metric.validation_duration_seconds,
                "pvc_scan_duration_seconds": metric.pvc_scan_duration_seconds,
                "network_probe_duration_seconds": metric.network_probe_duration_seconds,
                "total_rto_seconds": metric.total_rto_seconds,
                "rpo_seconds": metric.rpo_seconds,
                "extra_metrics": metric.extra_metrics,
            }
            if metric is not None
            else None
        ),
        "adversarial_extensions": _extract_adversarial_summary(validations),
        "validations": [
            {
                "category": v.category,
                "validator_name": v.validator_name,
                "outcome": v.outcome,
                "failure_code": v.failure_code,
                "mandatory": v.mandatory,
                "evidence_ref": v.evidence_ref,
                "explanation": str(
                    (v.findings or {}).get("explanation") or v.failure_code or v.outcome
                ),
                "findings": v.findings,
                "executed_at": v.executed_at.isoformat(),
            }
            for v in validations
        ],
    }


def persist_signed_report_sync(
    db: Session,
    *,
    drill: RecoveryDrill,
    app: Application,
    contract_version: ContractVersion,
    recovery_point: RecoveryPoint,
    validations: list[ValidationResult],
    metric: RecoveryMetric | None,
    decision_outcome: DecisionOutcome,
    recovery_order: list[str],
    signing_key: tuple[bytes, str] | None = None,
    html_output_dir: Path | None = None,
) -> EvidenceReport | None:
    """Create, hash, Ed25519-sign, and persist EvidenceReport if signing key is available."""
    key_material = signing_key if signing_key is not None else load_evidence_signing_private_key()
    if key_material is None:
        return None

    priv_pem, key_id = key_material
    payload = build_json_report_payload(
        drill=drill,
        app=app,
        contract_version=contract_version,
        recovery_point=recovery_point,
        validations=validations,
        metric=metric,
        decision_outcome=decision_outcome,
        recovery_order=recovery_order,
    )
    bundle = sign_evidence_report(
        payload,
        private_key_pem=priv_pem,
        signer_key_id=key_id,
    )

    html_path: str | None = None
    if html_output_dir is not None:
        html_output_dir.mkdir(parents=True, exist_ok=True)
        out_file = html_output_dir / f"{drill.id}.html"
        out_file.write_text(bundle.html_content, encoding="utf-8")
        html_path = str(out_file)

    existing = db.execute(
        select(EvidenceReport).where(EvidenceReport.drill_id == drill.id)
    ).scalar_one_or_none()
    if existing is not None:
        existing.report_hash_sha256 = bundle.report_hash_sha256
        existing.signature_ed25519 = bundle.signature_ed25519
        existing.signer_key_id = bundle.signer_key_id
        existing.decision = decision_outcome.decision
        existing.decision_explanation = decision_outcome.explanation
        existing.json_report = payload
        existing.html_report_path = html_path
        existing.generated_at = datetime.now(UTC)
        report = existing
    else:
        report = EvidenceReport(
            drill_id=drill.id,
            report_hash_sha256=bundle.report_hash_sha256,
            signature_ed25519=bundle.signature_ed25519,
            signer_key_id=bundle.signer_key_id,
            decision=decision_outcome.decision,
            decision_explanation=decision_outcome.explanation,
            json_report=payload,
            html_report_path=html_path,
            generated_at=datetime.now(UTC),
        )
        db.add(report)

    db.flush()
    db.add(
        AuditLog(
            user_id=None,
            action="evidence_report_signed",
            resource_type="evidence_report",
            resource_id=str(report.id),
            context={
                "drill_id": str(drill.id),
                "signer_key_id": bundle.signer_key_id,
                "report_hash_sha256": bundle.report_hash_sha256,
                "decision": decision_outcome.decision,
            },
        )
    )
    db.commit()
    return report


async def list_reports(
    db: AsyncSession,
    *,
    drill_id: uuid.UUID | None = None,
    decision: str | None = None,
) -> list[EvidenceReport]:
    """List persisted evidence reports ordered newest first."""
    stmt = select(EvidenceReport).order_by(EvidenceReport.generated_at.desc())
    if drill_id is not None:
        stmt = stmt.where(EvidenceReport.drill_id == drill_id)
    if decision is not None:
        stmt = stmt.where(EvidenceReport.decision == decision)
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def get_report_or_404(db: AsyncSession, report_id: uuid.UUID) -> EvidenceReport:
    """Fetch EvidenceReport by ID or raise 404."""
    result = await db.execute(
        select(EvidenceReport)
        .where(EvidenceReport.id == report_id)
        .execution_options(populate_existing=True)
    )
    report = result.scalar_one_or_none()
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"EvidenceReport {report_id} not found",
        )
    return report


def render_stored_report_html(report: EvidenceReport) -> str:
    """Render HTML view of a stored EvidenceReport cleanly on demand."""
    return render_evidence_html(
        dict(report.json_report),
        report_hash_sha256=report.report_hash_sha256,
        signature_ed25519=report.signature_ed25519,
        signer_key_id=report.signer_key_id,
    )


async def verify_stored_report(
    db: AsyncSession,
    report_id: uuid.UUID,
    *,
    actor_id: uuid.UUID | None,
    public_key_pem: bytes | None = None,
) -> EvidenceReportVerifyResponse:
    """Independently verify SHA-256 hash and Ed25519 signature of a persisted report."""
    report = await get_report_or_404(db, report_id)
    pub_pem = (
        public_key_pem
        if public_key_pem is not None
        else load_evidence_public_key(report.signer_key_id)
    )
    check = verify_evidence_report(
        json_report=dict(report.json_report),
        expected_hash_sha256=report.report_hash_sha256,
        signature_b64=report.signature_ed25519,
        public_key_pem=pub_pem,
    )
    await record_audit_log(
        db,
        user_id=actor_id,
        action="evidence_report_verified",
        resource_type="evidence_report",
        resource_id=str(report.id),
        context={
            "verified": check.verified,
            "hash_valid": check.hash_valid,
            "signature_valid": check.signature_valid,
        },
    )
    await db.commit()
    return EvidenceReportVerifyResponse(
        report_id=report.id,
        drill_id=report.drill_id,
        verified=check.verified,
        hash_valid=check.hash_valid,
        signature_valid=check.signature_valid,
        recomputed_hash_sha256=check.recomputed_hash_sha256,
        signer_key_id=report.signer_key_id,
        decision=report.decision,
        message=check.message,
    )
