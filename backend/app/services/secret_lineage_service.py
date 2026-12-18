"""Business service for Add-On 4 Secret HMAC Fingerprints & Rotation Approval."""
from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.security import SecretFingerprint
from app.schemas.secret_lineage import (
    SecretFingerprintSyncRequest,
    SecretRotationApproveRequest,
)
from app.security.secret_lineage import (
    collect_namespace_secret_fingerprints,
    load_hmac_fingerprint_key,
)
from app.services.application_service import get_application_or_404
from app.services.audit_service import record_audit_log
from app.validation.base import K8sClusterClient, K8sQueryError


async def sync_source_secret_fingerprints(
    db: AsyncSession,
    app_id: uuid.UUID,
    payload: SecretFingerprintSyncRequest,
    *,
    actor_id: uuid.UUID | None,
    source_client: K8sClusterClient | None = None,
    hmac_key_material: tuple[bytes, str] | None = None,
) -> list[SecretFingerprint]:
    """Collect source Secret HMAC-SHA256 fingerprints in memory and persist safe metadata."""
    app = await get_application_or_404(db, app_id)
    key_mat = hmac_key_material if hmac_key_material is not None else load_hmac_fingerprint_key()
    if key_mat is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "HMAC_KEY_UNAVAILABLE",
                "message": "HMAC fingerprint key is not configured on the backend host.",
            },
        )
    hmac_bytes, hmac_key_id = key_mat

    client = source_client or K8sClusterClient(
        settings.SOURCE_KUBECONFIG,
        kubectl_binary=settings.KUBECTL_BINARY,
    )
    try:
        records = collect_namespace_secret_fingerprints(
            client,
            namespace=app.source_namespace,
            cluster_id=payload.cluster_id,
            hmac_key=hmac_bytes,
            hmac_key_id=hmac_key_id,
        )
    except K8sQueryError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Unable to query source cluster Secrets: {exc}",
        ) from exc

    existing_rows = (
        await db.execute(
            select(SecretFingerprint).where(
                SecretFingerprint.application_id == app_id,
                SecretFingerprint.cluster_id == payload.cluster_id,
                SecretFingerprint.namespace == app.source_namespace,
            )
        )
    ).scalars().all()
    by_name = {r.secret_name: r for r in existing_rows}

    persisted: list[SecretFingerprint] = []
    for rec in records:
        row = by_name.get(rec.secret_name)
        if row is None:
            row = SecretFingerprint(
                application_id=app_id,
                cluster_id=rec.cluster_id,
                namespace=rec.namespace,
                secret_name=rec.secret_name,
                secret_uid=rec.secret_uid,
                secret_type=rec.secret_type,
                hmac_key_id=rec.hmac_key_id,
                fingerprint_hmac=rec.fingerprint_hmac,
                key_names=rec.key_names,
                rotation_status="baseline",
                collected_at=rec.collected_at,
            )
            db.add(row)
        else:
            changed = row.fingerprint_hmac != rec.fingerprint_hmac
            row.secret_uid = rec.secret_uid
            row.secret_type = rec.secret_type
            row.hmac_key_id = rec.hmac_key_id
            row.fingerprint_hmac = rec.fingerprint_hmac
            row.key_names = rec.key_names
            row.collected_at = rec.collected_at
            if changed and row.rotation_status != "approved":
                row.rotation_status = "unapproved"
        persisted.append(row)

    await db.flush()
    await record_audit_log(
        db,
        user_id=actor_id,
        action="secret_fingerprints.sync",
        resource_type="application",
        resource_id=str(app_id),
        context={
            "cluster_id": payload.cluster_id,
            "namespace": app.source_namespace,
            "hmac_key_id": hmac_key_id,
            "secret_count": len(persisted),
        },
    )
    await db.commit()
    for row in persisted:
        await db.refresh(row)
    return persisted


async def list_secret_fingerprints(
    db: AsyncSession,
    app_id: uuid.UUID,
) -> list[SecretFingerprint]:
    """List SecretFingerprint metadata records belonging to an application."""
    await get_application_or_404(db, app_id)
    res = await db.execute(
        select(SecretFingerprint)
        .where(SecretFingerprint.application_id == app_id)
        .order_by(SecretFingerprint.secret_name.asc())
    )
    return list(res.scalars().all())


async def approve_secret_rotation(
    db: AsyncSession,
    fingerprint_id: uuid.UUID,
    payload: SecretRotationApproveRequest,
    *,
    actor_id: uuid.UUID | None,
) -> SecretFingerprint:
    """Explicitly approve a rotated Secret fingerprint so recovery drills accept the rotation."""
    res = await db.execute(
        select(SecretFingerprint).where(SecretFingerprint.id == fingerprint_id)
    )
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"SecretFingerprint {fingerprint_id} not found",
        )
    row.rotation_status = "approved"
    await db.flush()
    await record_audit_log(
        db,
        user_id=actor_id,
        action="secret_fingerprint.approve_rotation",
        resource_type="secret_fingerprint",
        resource_id=str(row.id),
        context={
            "application_id": str(row.application_id),
            "secret_name": row.secret_name,
            "reason": payload.reason,
        },
    )
    await db.commit()
    await db.refresh(row)
    return row
