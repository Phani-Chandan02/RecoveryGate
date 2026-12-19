"""Network Containment & CNI Capabilities REST endpoints (Add-On 3)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.core.security import ViewerUser
from app.schemas.network_containment import ClusterNetworkCapabilitiesResponse
from app.security.containment_prober import ContainmentProbeRunner
from app.services import network_containment_service
from app.validation.base import K8sClusterClient

router = APIRouter()


def get_containment_k8s_client_dep() -> K8sClusterClient | None:
    """FastAPI dependency hook allowing tests to inject mock recovery cluster clients."""
    return None


def get_containment_probe_runner_dep() -> ContainmentProbeRunner | None:
    """FastAPI dependency hook allowing tests to inject deterministic probe runners."""
    return None


ContainmentK8sClientDep = Annotated[
    K8sClusterClient | None, Depends(get_containment_k8s_client_dep)
]
ContainmentProbeRunnerDep = Annotated[
    ContainmentProbeRunner | None, Depends(get_containment_probe_runner_dep)
]


@router.get(
    "/clusters/recovery/capabilities",
    response_model=ClusterNetworkCapabilitiesResponse,
    summary="Inspect live recovery cluster CNI and NetworkPolicy enforcement capability",
)
async def get_recovery_cluster_capabilities(
    _user: ViewerUser,
    recovery_client: ContainmentK8sClientDep,
    allowed_cni: Annotated[list[str] | None, Query()] = None,
) -> ClusterNetworkCapabilitiesResponse:
    return await network_containment_service.get_recovery_cluster_capabilities(
        recovery_client=recovery_client,
        allowed_cni=allowed_cni,
    )
