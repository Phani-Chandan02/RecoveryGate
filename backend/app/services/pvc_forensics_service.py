"""Business service for Add-On 1 PVC Merkle Forensics Baselines."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.contracts.contract_attestation import PublicKeyRegistry
from app.core.config import settings
from app.models.security import PvcBaseline
from app.recovery.provider import RecoverySafetyError, validate_disposable_recovery_target
from app.schemas.pvc_forensics import (
    PvcBaselineApproveRequest,
    PvcBaselineCanonicalResponse,
    PvcBaselineCreateRequest,
)
from app.security.pvc_forensics import (
    PVC_MANIFEST_CANONICALIZATION,
    FileManifestEntry,
    PvcInspectionError,
    build_baseline_manifest_payload,
    canonicalize_baseline_manifest,
    inspect_pvc_readonly,
    verify_baseline_manifest_integrity,
)
from app.services.application_service import get_application_or_404
from app.services.audit_service import record_audit_log
from app.services.contract_service import load_trusted_contract_keys
from app.validation.base import K8sClusterClient


def load_trusted_baseline_keys() -> PublicKeyRegistry:
    """Load trusted Ed25519 public keys from configured keys directory (never DB)."""
    registry = load_trusted_contract_keys()
    key_dir = Path(settings.CONTRACT_PUBLIC_KEYS_DIR)
    if not key_dir.is_dir() and not key_dir.is_absolute():
        repo_candidate = Path(__file__).resolve().parents[3] / key_dir
        if repo_candidate.is_dir():
            key_dir = repo_candidate
    pvc_pub = key_dir / "pvc_baseline_signing.pub"
    if pvc_pub.is_file():
        registry.register_file("recoverygate-pvc-baseline-v1", pvc_pub)
    return registry


async def create_pvc_baseline(
    db: AsyncSession,
    app_id: uuid.UUID,
    payload: PvcBaselineCreateRequest,
    *,
    actor_id: uuid.UUID | None,
    recovery_client: K8sClusterClient | None = None,
) -> PvcBaseline:
    """Create a pending versioned PVC Merkle baseline from entries or read-only inspection."""
    app = await get_application_or_404(db, app_id)

    manifest_entries: list[FileManifestEntry]
    if payload.capture_from_cluster:
        if not payload.inspection_namespace:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="inspection_namespace is required when capture_from_cluster is true.",
            )
        try:
            validate_disposable_recovery_target(
                payload.inspection_namespace,
                source_namespace=app.source_namespace,
            )
        except RecoverySafetyError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        client = recovery_client or K8sClusterClient(
            settings.RECOVERY_KUBECONFIG,
            kubectl_binary=settings.KUBECTL_BINARY,
        )
        try:
            snap = inspect_pvc_readonly(
                client,
                payload.inspection_namespace,
                payload.pvc_name,
                payload.excluded_paths,
                source_namespace=app.source_namespace,
            )
        except PvcInspectionError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to capture cleanroom PVC snapshot: {exc}",
            ) from exc
        manifest_entries = snap.entries
    elif payload.entries is not None:
        manifest_entries = [
            FileManifestEntry(
                path=e.path,
                file_type=e.file_type,
                size=e.size,
                mode=e.mode,
                uid=e.uid,
                gid=e.gid,
                sha256=e.sha256,
                symlink_target=e.symlink_target,
                is_elf=e.is_elf,
                hardlink_group=e.hardlink_group,
            )
            for e in payload.entries
        ]
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Either entries must be supplied or capture_from_cluster must be true.",
        )

    existing_rows = (
        await db.execute(
            select(PvcBaseline).where(
                PvcBaseline.application_id == app_id,
                PvcBaseline.policy_id == payload.policy_id,
            )
        )
    ).scalars().all()
    next_version = max((r.version for r in existing_rows), default=0) + 1

    manifest_dict, merkle_root, manifest_hash = build_baseline_manifest_payload(
        application_id=str(app_id),
        policy_id=payload.policy_id,
        pvc_name=payload.pvc_name,
        version=next_version,
        excluded_paths=payload.excluded_paths,
        entries=manifest_entries,
    )

    row = PvcBaseline(
        application_id=app_id,
        policy_id=payload.policy_id,
        pvc_name=payload.pvc_name,
        version=next_version,
        merkle_root=merkle_root,
        manifest_hash=manifest_hash,
        approval_status="pending",
        excluded_paths=list(manifest_dict["excluded_paths"]),
        file_tree_metadata={
            "canonicalization": PVC_MANIFEST_CANONICALIZATION,
            "entry_count": len(manifest_dict["entries"]),
            "entries": manifest_dict["entries"],
        },
    )
    db.add(row)
    await db.flush()

    await record_audit_log(
        db,
        user_id=actor_id,
        action="pvc_baseline.create",
        resource_type="pvc_baseline",
        resource_id=str(row.id),
        context={
            "application_id": str(app_id),
            "policy_id": payload.policy_id,
            "pvc_name": payload.pvc_name,
            "version": next_version,
            "merkle_root": merkle_root,
        },
    )
    await db.commit()
    await db.refresh(row)
    return row


async def list_pvc_baselines(
    db: AsyncSession,
    app_id: uuid.UUID,
) -> list[PvcBaseline]:
    """List PVC forensic baselines belonging to an application."""
    await get_application_or_404(db, app_id)
    res = await db.execute(
        select(PvcBaseline)
        .where(PvcBaseline.application_id == app_id)
        .order_by(PvcBaseline.created_at.desc(), PvcBaseline.version.desc())
    )
    return list(res.scalars().all())


async def get_pvc_baseline_or_404(
    db: AsyncSession,
    baseline_id: uuid.UUID,
) -> PvcBaseline:
    """Fetch a single PvcBaseline or raise 404."""
    res = await db.execute(select(PvcBaseline).where(PvcBaseline.id == baseline_id))
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"PvcBaseline {baseline_id} not found",
        )
    return row


def _baseline_row_manifest(row: PvcBaseline) -> dict[str, object]:
    meta = dict(row.file_tree_metadata or {})
    entries = meta.get("entries") or []
    return {
        "canonicalization": meta.get("canonicalization", PVC_MANIFEST_CANONICALIZATION),
        "application_id": str(row.application_id),
        "policy_id": row.policy_id,
        "pvc_name": row.pvc_name,
        "version": row.version,
        "merkle_root": row.merkle_root,
        "excluded_paths": sorted(set(str(p) for p in (row.excluded_paths or []))),
        "entries": entries,
    }


async def get_baseline_canonical_payload(
    db: AsyncSession,
    baseline_id: uuid.UUID,
) -> PvcBaselineCanonicalResponse:
    """Return canonical UTF-8 payload and SHA-256 manifest hash for offline Ed25519 signing."""
    row = await get_pvc_baseline_or_404(db, baseline_id)
    canonical_bytes = canonicalize_baseline_manifest(_baseline_row_manifest(row))
    return PvcBaselineCanonicalResponse(
        baseline_id=row.id,
        policy_id=row.policy_id,
        pvc_name=row.pvc_name,
        version=row.version,
        canonicalization_version=PVC_MANIFEST_CANONICALIZATION,
        merkle_root=row.merkle_root,
        manifest_hash=row.manifest_hash,
        canonical_payload_utf8=canonical_bytes.decode("utf-8"),
    )


async def approve_pvc_baseline(
    db: AsyncSession,
    baseline_id: uuid.UUID,
    payload: PvcBaselineApproveRequest,
    *,
    actor_id: uuid.UUID | None,
    key_registry: PublicKeyRegistry | None = None,
) -> PvcBaseline:
    """Verify Ed25519 signature over canonical manifest and mark PVC baseline approved."""
    row = await get_pvc_baseline_or_404(db, baseline_id)
    registry = key_registry if key_registry is not None else load_trusted_baseline_keys()

    row.signature = payload.signature_b64
    row.signer_key_id = payload.signer_key_id
    verification = verify_baseline_manifest_integrity(
        baseline=row,
        key_registry=registry,
        signed_manifest_required=True,
    )
    if not verification.verified:
        row.signature = None
        row.signer_key_id = None
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": verification.failure_code or "BASELINE_SIGNATURE_INVALID",
                "message": verification.message,
            },
        )

    row.approval_status = "approved"
    row.approved_by = actor_id
    row.approved_at = datetime.now(UTC)
    await db.flush()

    await record_audit_log(
        db,
        user_id=actor_id,
        action="pvc_baseline.approve",
        resource_type="pvc_baseline",
        resource_id=str(row.id),
        context={
            "policy_id": row.policy_id,
            "pvc_name": row.pvc_name,
            "version": row.version,
            "signer_key_id": payload.signer_key_id,
            "manifest_hash": row.manifest_hash,
        },
    )
    await db.commit()
    await db.refresh(row)
    return row
