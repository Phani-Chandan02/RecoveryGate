"""Incident Workspace, Taint Classification, Blast Radius, and Recovery Planning service."""
from __future__ import annotations

import asyncio
import uuid
from dataclasses import asdict
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.models.application import Application, ApplicationComponent, ComponentDependency
from app.models.contract import RecoveryContract
from app.models.incident import IncidentAffectedComponent, IncidentCase, RecoveryPlan
from app.models.recovery import RecoveryPoint
from app.planning.blast_radius import (
    BlastRadiusAnalysis,
    analyze_blast_radius,
    classify_recovery_points,
)
from app.planning.dependency_graph import DependencyCycleError
from app.planning.recovery_planner import GeneratedRecoveryPlan, generate_recovery_plan
from app.schemas.incident import (
    AffectedComponentInput,
    AffectedComponentResponse,
    AffectedComponentsUpdateRequest,
    BlastRadiusResponse,
    ExposurePathOut,
    GraphEdgeOut,
    GraphNodeOut,
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentResponse,
    RecoveryPlanResponse,
    TaintAssessmentOut,
)
from app.services.audit_service import record_audit_log
from app.validation.base import K8sClusterClient


async def _load_component_context(
    db: AsyncSession,
) -> tuple[dict[uuid.UUID, ApplicationComponent], dict[uuid.UUID, Application]]:
    apps_res = await db.execute(
        select(Application).options(selectinload(Application.components))
    )
    apps = list(apps_res.scalars().all())
    app_by_id = {app.id: app for app in apps}
    comp_by_id = {comp.id: comp for app in apps for comp in app.components}
    return comp_by_id, app_by_id


async def _format_incident_response(
    db: AsyncSession,
    incident: IncidentCase,
) -> IncidentResponse:
    comp_by_id, app_by_id = await _load_component_context(db)
    affected: list[AffectedComponentResponse] = []
    for item in incident.affected_components:
        comp = comp_by_id.get(item.component_id)
        if comp is None:
            continue
        app_obj = app_by_id.get(comp.application_id)
        affected.append(
            AffectedComponentResponse(
                id=item.id,
                incident_id=incident.id,
                component_id=item.component_id,
                component_name=comp.name,
                application_id=comp.application_id,
                application_name=app_obj.name if app_obj else "unknown",
                compromise_status=item.compromise_status,
                notes=item.notes,
            )
        )
    return IncidentResponse(
        id=incident.id,
        title=incident.title,
        category=incident.category,
        status=incident.status,
        earliest_compromise_at=incident.earliest_compromise_at,
        compromise_window_end=incident.compromise_window_end,
        timing_confidence=incident.timing_confidence,
        created_by=incident.created_by,
        created_at=incident.created_at,
        affected_components=affected,
    )


async def _sync_incident_taints(
    db: AsyncSession,
    incident: IncidentCase,
    comp_by_id: dict[uuid.UUID, ApplicationComponent],
) -> None:
    impacted_app_ids = {
        comp_by_id[ac.component_id].application_id
        for ac in incident.affected_components
        if ac.component_id in comp_by_id
    }
    if not impacted_app_ids:
        return
    rp_res = await db.execute(
        select(RecoveryPoint).where(RecoveryPoint.application_id.in_(impacted_app_ids))
    )
    rps = list(rp_res.scalars().all())
    if not rps:
        return

    assessments = classify_recovery_points(
        rps,
        earliest_compromise_at=incident.earliest_compromise_at,
        compromise_window_end=incident.compromise_window_end,
        timing_confidence=incident.timing_confidence,
        impacted_application_ids=impacted_app_ids,
    )
    status_by_id = {uuid.UUID(a.recovery_point_id): a.taint_status for a in assessments}
    for rp in rps:
        if rp.taint_status != "APPROVED_FOR_RECOVERY" and rp.id in status_by_id:
            rp.taint_status = status_by_id[rp.id]


async def _validate_affected_inputs(
    db: AsyncSession,
    items: list[AffectedComponentInput],
) -> dict[uuid.UUID, ApplicationComponent]:
    comp_by_id, _ = await _load_component_context(db)
    for item in items:
        if item.component_id not in comp_by_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"ApplicationComponent {item.component_id} not found",
            )
    return comp_by_id


async def get_incident_or_404(db: AsyncSession, incident_id: uuid.UUID) -> IncidentCase:
    """Return IncidentCase with affected components and recovery plans or raise 404."""
    result = await db.execute(
        select(IncidentCase)
        .options(
            selectinload(IncidentCase.affected_components),
            selectinload(IncidentCase.recovery_plans),
        )
        .where(IncidentCase.id == incident_id)
        .execution_options(populate_existing=True)
    )
    incident = result.scalar_one_or_none()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"IncidentCase {incident_id} not found",
        )
    return incident


async def create_incident(
    db: AsyncSession,
    payload: IncidentCreateRequest,
    *,
    actor_id: uuid.UUID | None,
) -> IncidentResponse:
    """Create a new incident case, link affected components, and classify candidate backups."""
    comp_by_id = await _validate_affected_inputs(db, payload.affected_components)

    incident = IncidentCase(
        title=payload.title,
        category=payload.category,
        status="open",
        earliest_compromise_at=payload.earliest_compromise_at,
        compromise_window_end=payload.compromise_window_end,
        timing_confidence=payload.timing_confidence,
        created_by=actor_id,
    )
    db.add(incident)
    await db.flush()

    seen: set[uuid.UUID] = set()
    for item in payload.affected_components:
        if item.component_id in seen:
            continue
        seen.add(item.component_id)
        db.add(
            IncidentAffectedComponent(
                incident_id=incident.id,
                component_id=item.component_id,
                compromise_status=item.compromise_status,
                notes=item.notes,
            )
        )
    await db.flush()

    loaded = await get_incident_or_404(db, incident.id)
    await _sync_incident_taints(db, loaded, comp_by_id)
    await record_audit_log(
        db,
        user_id=actor_id,
        action="incident_created",
        resource_type="incident",
        resource_id=str(incident.id),
        context={
            "category": incident.category,
            "affected_count": len(seen),
            "timing_confidence": incident.timing_confidence,
        },
    )
    await db.commit()
    refreshed = await get_incident_or_404(db, incident.id)
    return await _format_incident_response(db, refreshed)


async def list_incidents(db: AsyncSession) -> list[IncidentResponse]:
    """List incident cases newest first."""
    res = await db.execute(
        select(IncidentCase)
        .options(selectinload(IncidentCase.affected_components))
        .order_by(IncidentCase.created_at.desc())
        .execution_options(populate_existing=True)
    )
    incidents = list(res.scalars().all())
    return [await _format_incident_response(db, inc) for inc in incidents]


async def update_affected_components(
    db: AsyncSession,
    incident_id: uuid.UUID,
    payload: AffectedComponentsUpdateRequest,
    *,
    actor_id: uuid.UUID | None,
) -> IncidentResponse:
    """Upsert affected components for an incident and refresh recovery-point taints."""
    incident = await get_incident_or_404(db, incident_id)
    comp_by_id = await _validate_affected_inputs(db, payload.components)

    existing_by_comp = {ac.component_id: ac for ac in incident.affected_components}
    for item in payload.components:
        row = existing_by_comp.get(item.component_id)
        if row is None:
            db.add(
                IncidentAffectedComponent(
                    incident_id=incident.id,
                    component_id=item.component_id,
                    compromise_status=item.compromise_status,
                    notes=item.notes,
                )
            )
        else:
            row.compromise_status = item.compromise_status
            row.notes = item.notes

    await db.flush()
    reloaded = await get_incident_or_404(db, incident.id)
    await _sync_incident_taints(db, reloaded, comp_by_id)
    await record_audit_log(
        db,
        user_id=actor_id,
        action="incident_affected_components_updated",
        resource_type="incident",
        resource_id=str(incident.id),
        context={"updated_count": len(payload.components)},
    )
    await db.commit()
    final = await get_incident_or_404(db, incident.id)
    return await _format_incident_response(db, final)


async def get_incident_detail(
    db: AsyncSession,
    incident_id: uuid.UUID,
) -> IncidentDetailResponse:
    """Return full incident detail, recovery point taint classifications, and plans."""
    incident = await get_incident_or_404(db, incident_id)
    comp_by_id, _ = await _load_component_context(db)
    impacted_app_ids = {
        comp_by_id[ac.component_id].application_id
        for ac in incident.affected_components
        if ac.component_id in comp_by_id
    }
    rp_res = await db.execute(
        select(RecoveryPoint).order_by(RecoveryPoint.backup_created_at.desc())
    )
    rps = list(rp_res.scalars().all())
    taint_rows = classify_recovery_points(
        rps,
        earliest_compromise_at=incident.earliest_compromise_at,
        compromise_window_end=incident.compromise_window_end,
        timing_confidence=incident.timing_confidence,
        impacted_application_ids=impacted_app_ids or None,
    )
    plans_sorted = sorted(
        incident.recovery_plans, key=lambda p: p.generated_at, reverse=True
    )
    return IncidentDetailResponse(
        incident=await _format_incident_response(db, incident),
        tainted_recovery_points=[
            TaintAssessmentOut(**asdict(item)) for item in taint_rows
        ],
        recovery_plans=[RecoveryPlanResponse.model_validate(p) for p in plans_sorted],
    )


async def _load_planning_universe(
    db: AsyncSession,
) -> tuple[
    list[Application],
    list[ComponentDependency],
    list[RecoveryPoint],
    list[RecoveryContract],
]:
    apps = list(
        (
            await db.execute(
                select(Application).options(selectinload(Application.components))
            )
        )
        .scalars()
        .all()
    )
    deps = list((await db.execute(select(ComponentDependency))).scalars().all())
    rps = list((await db.execute(select(RecoveryPoint))).scalars().all())
    contracts = list(
        (
            await db.execute(
                select(RecoveryContract).options(selectinload(RecoveryContract.versions))
            )
        )
        .scalars()
        .all()
    )
    return apps, deps, rps, contracts


async def compute_incident_blast_radius(
    db: AsyncSession,
    incident_id: uuid.UUID,
    *,
    discover_cluster: bool = False,
    source_k8s_client: K8sClusterClient | None = None,
) -> BlastRadiusResponse:
    """Compute dual-layer functional + trust/access blast radius for an incident."""
    incident = await get_incident_or_404(db, incident_id)
    apps, deps, rps, _ = await _load_planning_universe(db)
    compromised_statuses = {
        ac.component_id: ac.compromise_status for ac in incident.affected_components
    }
    k8s_client = source_k8s_client
    if k8s_client is None and discover_cluster:
        k8s_client = K8sClusterClient(settings.SOURCE_KUBECONFIG)

    analysis = await asyncio.to_thread(
        analyze_blast_radius,
        applications=apps,
        dependencies=deps,
        recovery_points=rps,
        compromised_component_statuses=compromised_statuses,
        earliest_compromise_at=incident.earliest_compromise_at,
        compromise_window_end=incident.compromise_window_end,
        timing_confidence=incident.timing_confidence,
        source_k8s_client=k8s_client,
    )
    return BlastRadiusResponse(
        incident_id=incident.id,
        graph_snapshot_hash=analysis.graph_snapshot_hash,
        nodes=[GraphNodeOut(**asdict(n)) for n in analysis.nodes],
        edges=[GraphEdgeOut(**asdict(e)) for e in analysis.edges],
        compromised_node_ids=analysis.compromised_node_ids,
        downstream_impacted_components=analysis.downstream_impacted_components,
        exposure_paths=[ExposurePathOut(**asdict(p)) for p in analysis.exposure_paths],
        secrets_to_rotate=analysis.secrets_to_rotate,
        shared_volumes=analysis.shared_volumes,
        service_account_findings=analysis.service_account_findings,
        recovery_point_classifications=[
            TaintAssessmentOut(**asdict(t))
            for t in analysis.recovery_point_classifications
        ],
        disclaimer=analysis.disclaimer,
    )


async def generate_and_save_recovery_plan(
    db: AsyncSession,
    incident_id: uuid.UUID,
    *,
    actor_id: uuid.UUID | None,
    discover_cluster: bool = False,
    source_k8s_client: K8sClusterClient | None = None,
) -> RecoveryPlanResponse:
    """Generate and persist an explainable topological + quarantine-first recovery plan."""
    incident = await get_incident_or_404(db, incident_id)
    apps, deps, rps, contracts = await _load_planning_universe(db)
    compromised_statuses = {
        ac.component_id: ac.compromise_status for ac in incident.affected_components
    }
    k8s_client = source_k8s_client
    if k8s_client is None and discover_cluster:
        k8s_client = K8sClusterClient(settings.SOURCE_KUBECONFIG)

    def _compute() -> tuple[BlastRadiusAnalysis, GeneratedRecoveryPlan]:
        blast = analyze_blast_radius(
            applications=apps,
            dependencies=deps,
            recovery_points=rps,
            compromised_component_statuses=compromised_statuses,
            earliest_compromise_at=incident.earliest_compromise_at,
            compromise_window_end=incident.compromise_window_end,
            timing_confidence=incident.timing_confidence,
            source_k8s_client=k8s_client,
        )
        plan = generate_recovery_plan(
            applications=apps,
            dependencies=deps,
            recovery_points=rps,
            contracts=contracts,
            compromised_component_statuses=compromised_statuses,
            blast_radius=blast,
        )
        return blast, plan

    try:
        _, generated = await asyncio.to_thread(_compute)
    except DependencyCycleError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    plan_row = RecoveryPlan(
        incident_id=incident.id,
        graph_snapshot_hash=generated.graph_snapshot_hash,
        ordered_steps=generated.ordered_steps,
        quarantine_actions=generated.quarantine_actions,
        credential_rotations=generated.credential_rotations,
        taint_classifications=generated.taint_classifications,
        generated_at=datetime.now(UTC),
    )
    db.add(plan_row)
    await db.flush()
    await record_audit_log(
        db,
        user_id=actor_id,
        action="recovery_plan_generated",
        resource_type="recovery_plan",
        resource_id=str(plan_row.id),
        context={
            "incident_id": str(incident.id),
            "graph_snapshot_hash": plan_row.graph_snapshot_hash,
            "steps_count": len(plan_row.ordered_steps),
        },
    )
    await db.commit()
    return RecoveryPlanResponse.model_validate(plan_row)
