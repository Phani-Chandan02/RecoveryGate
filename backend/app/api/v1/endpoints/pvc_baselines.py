"""PVC Forensics Baselines REST endpoints (Add-On 1)."""
from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends

from app.contracts.contract_attestation import PublicKeyRegistry
from app.core.security import DbSession, SecurityEngineerUser, ViewerUser
from app.schemas.pvc_forensics import (
    PvcBaselineApproveRequest,
    PvcBaselineCanonicalResponse,
    PvcBaselineResponse,
)
from app.services import pvc_forensics_service
from app.validation.base import K8sClusterClient

router = APIRouter()


def get_recovery_k8s_client_dep() -> K8sClusterClient | None:
    """FastAPI dependency hook allowing tests to inject a mock recovery cluster client."""
    return None


def get_baseline_key_registry_dep() -> PublicKeyRegistry | None:
    """FastAPI dependency hook allowing tests to inject an isolated Ed25519 key registry."""
    return None


RecoveryK8sClientDep = Annotated[K8sClusterClient | None, Depends(get_recovery_k8s_client_dep)]
BaselineKeyRegistryDep = Annotated[PublicKeyRegistry | None, Depends(get_baseline_key_registry_dep)]


@router.get(
    "/{baseline_id}",
    response_model=PvcBaselineResponse,
    summary="Inspect a single PVC forensic baseline",
)
async def get_pvc_baseline(
    baseline_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> PvcBaselineResponse:
    row = await pvc_forensics_service.get_pvc_baseline_or_404(db, baseline_id)
    return PvcBaselineResponse.model_validate(row)


@router.post(
    "/{baseline_id}/canonical",
    response_model=PvcBaselineCanonicalResponse,
    summary="Export canonical JSON payload and SHA-256 hash of a PVC baseline for offline signing",
)
async def export_pvc_baseline_canonical(
    baseline_id: uuid.UUID,
    db: DbSession,
    _user: SecurityEngineerUser,
) -> PvcBaselineCanonicalResponse:
    return await pvc_forensics_service.get_baseline_canonical_payload(db, baseline_id)


@router.post(
    "/{baseline_id}/approve",
    response_model=PvcBaselineResponse,
    summary="Attach detached Ed25519 signature and approve a PVC forensic baseline",
)
async def approve_pvc_baseline(
    baseline_id: uuid.UUID,
    payload: PvcBaselineApproveRequest,
    db: DbSession,
    current_user: SecurityEngineerUser,
    key_registry: BaselineKeyRegistryDep,
) -> PvcBaselineResponse:
    row = await pvc_forensics_service.approve_pvc_baseline(
        db,
        baseline_id,
        payload,
        actor_id=current_user.id,
        key_registry=key_registry,
    )
    return PvcBaselineResponse.model_validate(row)
