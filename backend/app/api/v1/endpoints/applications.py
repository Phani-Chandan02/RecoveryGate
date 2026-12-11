"""Applications and Dependency Graph API endpoints."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from app.core.security import DbSession, OperatorUser, ViewerUser
from app.schemas.application import (
    ApplicationCreate,
    ApplicationResponse,
    ApplicationUpdate,
    DependencyCreate,
    DependencyEdgeResponse,
    DependencyGraphResponse,
)
from app.services import application_service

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
