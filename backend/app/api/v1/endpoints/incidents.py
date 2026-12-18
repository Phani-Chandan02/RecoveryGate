"""Incidents & Recovery Planning REST API endpoints."""
from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.core.security import DbSession, OperatorUser, ViewerUser
from app.schemas.incident import (
    AffectedComponentsUpdateRequest,
    BlastRadiusResponse,
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentResponse,
    RecoveryPlanResponse,
)
from app.services import incident_service
from app.validation.base import K8sClusterClient

router = APIRouter()


def get_source_k8s_client_dep() -> K8sClusterClient | None:
    """FastAPI dependency hook allowing tests to supply mock cluster clients."""
    return None


SourceK8sClientDep = Annotated[K8sClusterClient | None, Depends(get_source_k8s_client_dep)]


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register an incident case with compromise timing and affected components",
)
async def create_incident(
    payload: IncidentCreateRequest,
    db: DbSession,
    current_user: OperatorUser,
) -> IncidentResponse:
    return await incident_service.create_incident(db, payload, actor_id=current_user.id)


@router.get(
    "",
    response_model=list[IncidentResponse],
    summary="List incident cases",
)
async def list_incidents(
    db: DbSession,
    _user: ViewerUser,
) -> list[IncidentResponse]:
    return await incident_service.list_incidents(db)


@router.get(
    "/{incident_id}",
    response_model=IncidentDetailResponse,
    summary="Get incident details, tainted recovery points, and generated recovery plans",
)
async def get_incident(
    incident_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> IncidentDetailResponse:
    return await incident_service.get_incident_detail(db, incident_id)


@router.post(
    "/{incident_id}/affected-components",
    response_model=IncidentResponse,
    summary="Mark affected or compromised components on an incident case",
)
async def update_affected_components(
    incident_id: uuid.UUID,
    payload: AffectedComponentsUpdateRequest,
    db: DbSession,
    current_user: OperatorUser,
) -> IncidentResponse:
    return await incident_service.update_affected_components(
        db,
        incident_id,
        payload,
        actor_id=current_user.id,
    )


@router.get(
    "/{incident_id}/blast-radius",
    response_model=BlastRadiusResponse,
    summary="Compute dual-layer blast radius and potential exposure paths",
)
async def get_blast_radius(
    incident_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
    source_client: SourceK8sClientDep,
    discover_cluster: bool = False,
) -> BlastRadiusResponse:
    return await incident_service.compute_incident_blast_radius(
        db,
        incident_id,
        discover_cluster=discover_cluster,
        source_k8s_client=source_client,
    )


@router.post(
    "/{incident_id}/recovery-plan",
    response_model=RecoveryPlanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate an explainable topological and quarantine-first recovery plan",
)
async def generate_recovery_plan(
    incident_id: uuid.UUID,
    db: DbSession,
    current_user: OperatorUser,
    source_client: SourceK8sClientDep,
    discover_cluster: bool = False,
) -> RecoveryPlanResponse:
    return await incident_service.generate_and_save_recovery_plan(
        db,
        incident_id,
        actor_id=current_user.id,
        discover_cluster=discover_cluster,
        source_k8s_client=source_client,
    )
