"""Applications and Dependency Graph API endpoints."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from app.api.v1.endpoints.pvc_baselines import RecoveryK8sClientDep
from app.core.security import DbSession, OperatorUser, SecurityEngineerUser, ViewerUser
from app.schemas.application import (
    ApplicationCreate,
    ApplicationResponse,
    ApplicationUpdate,
    DependencyCreate,
    DependencyEdgeResponse,
    DependencyGraphResponse,
)
from app.schemas.pvc_forensics import PvcBaselineCreateRequest, PvcBaselineResponse
from app.schemas.recovery import BackupCreateRequest, RecoveryPointResponse
from app.services import application_service, pvc_forensics_service, recovery_service
from app.services.recovery_service import RecoveryProviderDep

router = APIRouter()


@router.post(
    "",
    response_model=ApplicationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a protected application",
)
async def create_application(
    payload: ApplicationCreate,
    db: DbSession,
    current_user: OperatorUser,
) -> ApplicationResponse:
    app_obj = await application_service.create_application(
        db, payload, actor_id=current_user.id
    )
    return ApplicationResponse.model_validate(app_obj)


@router.get("", response_model=list[ApplicationResponse], summary="List registered applications")
async def list_applications(
    db: DbSession,
    _user: ViewerUser,
) -> list[ApplicationResponse]:
    apps = await application_service.list_applications(db)
    return [ApplicationResponse.model_validate(a) for a in apps]


@router.get("/{app_id}", response_model=ApplicationResponse, summary="Get application details")
async def get_application(
    app_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> ApplicationResponse:
    app_obj = await application_service.get_application_or_404(db, app_id)
    return ApplicationResponse.model_validate(app_obj)


@router.put("/{app_id}", response_model=ApplicationResponse, summary="Update application")
async def update_application(
    app_id: uuid.UUID,
    payload: ApplicationUpdate,
    db: DbSession,
    current_user: OperatorUser,
) -> ApplicationResponse:
    app_obj = await application_service.update_application(
        db, app_id, payload, actor_id=current_user.id
    )
    return ApplicationResponse.model_validate(app_obj)


@router.post(
    "/{app_id}/dependencies",
    response_model=DependencyEdgeResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add a directed component dependency edge (rejects cycles)",
)
async def add_dependency(
    app_id: uuid.UUID,
    payload: DependencyCreate,
    db: DbSession,
    current_user: OperatorUser,
) -> DependencyEdgeResponse:
    return await application_service.add_dependency_edge(
        db, app_id, payload, actor_id=current_user.id
    )


@router.get(
    "/{app_id}/dependency-graph",
    response_model=DependencyGraphResponse,
    summary="Inspect application dependency graph and recovery ordering",
)
async def get_dependency_graph(
    app_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> DependencyGraphResponse:
    return await application_service.get_dependency_graph(db, app_id)


@router.post(
    "/{app_id}/backups/sync",
    response_model=list[RecoveryPointResponse],
    summary="Synchronize recovery points for an application from the RecoveryProvider",
)
async def sync_application_recovery_points(
    app_id: uuid.UUID,
    db: DbSession,
    current_user: OperatorUser,
    provider: RecoveryProviderDep,
) -> list[RecoveryPointResponse]:
    points = await recovery_service.sync_recovery_points(
        db,
        app_id,
        actor_id=current_user.id,
        provider=provider,
    )
    return [RecoveryPointResponse.model_validate(rp) for rp in points]


@router.post(
    "/{app_id}/backups",
    response_model=RecoveryPointResponse,
    status_code=201,
    summary="Create an on-demand Velero backup for an application",
)
async def create_application_backup(
    app_id: uuid.UUID,
    payload: BackupCreateRequest,
    db: DbSession,
    current_user: OperatorUser,
    provider: RecoveryProviderDep,
) -> RecoveryPointResponse:
    rp = await recovery_service.trigger_backup(
        db,
        app_id,
        payload,
        actor_id=current_user.id,
        provider=provider,
    )
    return RecoveryPointResponse.model_validate(rp)


@router.get(
    "/{app_id}/recovery-points",
    response_model=list[RecoveryPointResponse],
    summary="List recovery points belonging to an application",
)
async def list_application_recovery_points(
    app_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> list[RecoveryPointResponse]:
    points = await recovery_service.list_recovery_points(db, application_id=app_id)
    return [RecoveryPointResponse.model_validate(rp) for rp in points]


@router.post(
    "/{app_id}/pvc-baselines",
    response_model=PvcBaselineResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a versioned PVC Merkle-tree baseline from entries or a cleanroom PVC",
)
async def create_application_pvc_baseline(
    app_id: uuid.UUID,
    payload: PvcBaselineCreateRequest,
    db: DbSession,
    current_user: SecurityEngineerUser,
    recovery_client: RecoveryK8sClientDep,
) -> PvcBaselineResponse:
    row = await pvc_forensics_service.create_pvc_baseline(
        db,
        app_id,
        payload,
        actor_id=current_user.id,
        recovery_client=recovery_client,
    )
    return PvcBaselineResponse.model_validate(row)


@router.get(
    "/{app_id}/pvc-baselines",
    response_model=list[PvcBaselineResponse],
    summary="List PVC forensic baselines for an application",
)
async def list_application_pvc_baselines(
    app_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> list[PvcBaselineResponse]:
    rows = await pvc_forensics_service.list_pvc_baselines(db, app_id)
    return [PvcBaselineResponse.model_validate(r) for r in rows]
