"""Secret Lineage REST endpoints (Add-On 4)."""
from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends

from app.core.security import DbSession, SecurityEngineerUser
from app.schemas.secret_lineage import (
    SecretFingerprintResponse,
    SecretRotationApproveRequest,
)
from app.services import secret_lineage_service
from app.validation.base import K8sClusterClient

router = APIRouter()


def get_source_secret_k8s_client_dep() -> K8sClusterClient | None:
    """FastAPI dependency hook allowing tests to supply mock source cluster clients."""
    return None


def get_hmac_key_material_dep() -> tuple[bytes, str] | None:
    """FastAPI dependency hook allowing tests to supply ephemeral HMAC key material."""
    return None


SourceSecretK8sClientDep = Annotated[
    K8sClusterClient | None, Depends(get_source_secret_k8s_client_dep)
]
HmacKeyMaterialDep = Annotated[tuple[bytes, str] | None, Depends(get_hmac_key_material_dep)]


@router.post(
    "/{fingerprint_id}/approve-rotation",
    response_model=SecretFingerprintResponse,
    summary="Explicitly approve a Secret fingerprint change as an authorized rotation",
)
async def approve_secret_rotation(
    fingerprint_id: uuid.UUID,
    payload: SecretRotationApproveRequest,
    db: DbSession,
    current_user: SecurityEngineerUser,
) -> SecretFingerprintResponse:
    row = await secret_lineage_service.approve_secret_rotation(
        db,
        fingerprint_id,
        payload,
        actor_id=current_user.id,
    )
    return SecretFingerprintResponse.model_validate(row)
