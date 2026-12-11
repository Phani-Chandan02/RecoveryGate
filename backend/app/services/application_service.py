"""Application and Dependency business service."""
from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.application import (
    Application,
    ApplicationComponent,
    ComponentDependency,
)
from app.planning.dependency_graph import (
    ComponentNode,
    DependencyCycleError,
    compute_recovery_order,
)
from app.schemas.application import (
    ApplicationCreate,
    ApplicationUpdate,
    ComponentResponse,
    DependencyCreate,
    DependencyEdgeResponse,
    DependencyGraphResponse,
)
from app.services.audit_service import record_audit_log


async def create_application(
    db: AsyncSession,
    payload: ApplicationCreate,
    *,
    actor_id: uuid.UUID | None,
) -> Application:
    existing = await db.execute(select(Application).where(Application.name == payload.name))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Application '{payload.name}' already exists",
        )

    app_obj = Application(
        name=payload.name,
        criticality=payload.criticality,
        source_namespace=payload.source_namespace,
        description=payload.description,
    )
    db.add(app_obj)
    await db.flush()

    seen_names: set[str] = set()
    for comp in payload.components:
        if comp.name in seen_names:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Duplicate component name '{comp.name}'",
            )
        seen_names.add(comp.name)
        db.add(
            ApplicationComponent(
                application_id=app_obj.id,
                name=comp.name,
                component_type=comp.component_type,
                criticality=comp.criticality,
                namespace=comp.namespace,
                image_reference=comp.image_reference,
                image_digest=comp.image_digest,
            )
        )

    await record_audit_log(
        db,
        user_id=actor_id,
        action="application.create",
        resource_type="application",
        resource_id=str(app_obj.id),
        context={"name": app_obj.name, "criticality": app_obj.criticality},
    )
    await db.commit()
    return await get_application_or_404(db, app_obj.id)


async def list_applications(db: AsyncSession) -> list[Application]:
    result = await db.execute(
        select(Application)
        .options(selectinload(Application.components))
        .order_by(Application.created_at.desc())
    )
    return list(result.scalars().all())


async def get_application_or_404(db: AsyncSession, app_id: uuid.UUID) -> Application:
    result = await db.execute(
        select(Application)
        .options(selectinload(Application.components))
        .where(Application.id == app_id)
        .execution_options(populate_existing=True)
    )
    app_obj = result.scalar_one_or_none()
    if app_obj is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Application {app_id} not found",
        )
    return app_obj


async def update_application(
    db: AsyncSession,
    app_id: uuid.UUID,
    payload: ApplicationUpdate,
    *,
    actor_id: uuid.UUID | None,
) -> Application:
    app_obj = await get_application_or_404(db, app_id)
    if payload.criticality is not None:
        app_obj.criticality = payload.criticality
    if payload.source_namespace is not None:
        app_obj.source_namespace = payload.source_namespace
    if payload.description is not None:
        app_obj.description = payload.description

    await record_audit_log(
        db,
        user_id=actor_id,
        action="application.update",
        resource_type="application",
        resource_id=str(app_obj.id),
        context={"name": app_obj.name},
    )
    await db.commit()
    return await get_application_or_404(db, app_id)


async def add_dependency_edge(
    db: AsyncSession,
    app_id: uuid.UUID,
    payload: DependencyCreate,
    *,
    actor_id: uuid.UUID | None,
) -> DependencyEdgeResponse:
    app_obj = await get_application_or_404(db, app_id)
    comp_by_name = {c.name: c for c in app_obj.components}

    from_comp = comp_by_name.get(payload.from_component_name)
    to_comp = comp_by_name.get(payload.to_component_name)
    if from_comp is None or to_comp is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Both source and target components must belong to the application",
        )

    existing_edges_res = await db.execute(
        select(ComponentDependency).where(
            ComponentDependency.from_component_id.in_([c.id for c in app_obj.components])
        )
    )
    existing_edges = list(existing_edges_res.scalars().all())
    comp_by_id = {c.id: c for c in app_obj.components}

    deps_map: dict[str, list[str]] = {c.name: [] for c in app_obj.components}
    for edge in existing_edges:
        if edge.dependency_type == "DEPENDS_ON":
            src = comp_by_id[edge.from_component_id].name
            dst = comp_by_id[edge.to_component_id].name
            deps_map[src].append(dst)

    if payload.dependency_type == "DEPENDS_ON":
        deps_map[from_comp.name].append(to_comp.name)
        nodes = [
            ComponentNode(
                name=c.name,
                criticality=c.criticality,
                component_type=c.component_type,
                depends_on=tuple(deps_map[c.name]),
            )
            for c in app_obj.components
        ]
        try:
            compute_recovery_order(nodes)
        except DependencyCycleError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    new_edge = ComponentDependency(
        from_component_id=from_comp.id,
        to_component_id=to_comp.id,
        dependency_type=payload.dependency_type,
        confidence=payload.confidence,
        evidence_metadata=payload.evidence_metadata,
    )
    db.add(new_edge)
    await db.flush()

    await record_audit_log(
        db,
        user_id=actor_id,
        action="dependency.create",
        resource_type="dependency",
        resource_id=str(new_edge.id),
        context={
            "application_id": str(app_id),
            "from": from_comp.name,
            "to": to_comp.name,
            "type": payload.dependency_type,
        },
    )
    await db.commit()

    return DependencyEdgeResponse(
        id=new_edge.id,
        from_component_id=from_comp.id,
        to_component_id=to_comp.id,
        from_component_name=from_comp.name,
        to_component_name=to_comp.name,
        dependency_type=new_edge.dependency_type,
        confidence=new_edge.confidence,
        evidence_metadata=new_edge.evidence_metadata,
    )


async def get_dependency_graph(
    db: AsyncSession, app_id: uuid.UUID
) -> DependencyGraphResponse:
    app_obj = await get_application_or_404(db, app_id)
    comp_ids = [c.id for c in app_obj.components]
    edges: list[ComponentDependency] = []
    if comp_ids:
        res = await db.execute(
            select(ComponentDependency).where(
                ComponentDependency.from_component_id.in_(comp_ids)
            )
        )
        edges = list(res.scalars().all())

    comp_by_id = {c.id: c for c in app_obj.components}
    deps_map: dict[str, list[str]] = {c.name: [] for c in app_obj.components}
    edge_responses: list[DependencyEdgeResponse] = []

    for edge in edges:
        src = comp_by_id[edge.from_component_id]
        dst = comp_by_id[edge.to_component_id]
        if edge.dependency_type == "DEPENDS_ON":
            deps_map[src.name].append(dst.name)
        edge_responses.append(
            DependencyEdgeResponse(
                id=edge.id,
                from_component_id=edge.from_component_id,
                to_component_id=edge.to_component_id,
                from_component_name=src.name,
                to_component_name=dst.name,
                dependency_type=edge.dependency_type,
                confidence=edge.confidence,
                evidence_metadata=edge.evidence_metadata,
            )
        )

    nodes = [
        ComponentNode(
            name=c.name,
            criticality=c.criticality,
            component_type=c.component_type,
            depends_on=tuple(deps_map[c.name]),
        )
        for c in app_obj.components
    ]
    order = compute_recovery_order(nodes) if nodes else []

    return DependencyGraphResponse(
        application_id=app_obj.id,
        application_name=app_obj.name,
        nodes=[ComponentResponse.model_validate(c) for c in app_obj.components],
        edges=edge_responses,
        recommended_recovery_order=order,
    )
