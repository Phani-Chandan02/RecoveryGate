"""Database-backed Executive Overview and Audit Log query services."""
from __future__ import annotations

import uuid

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.application import Application
from app.models.contract import RecoveryContract
from app.models.evidence import EvidenceReport
from app.models.incident import IncidentCase
from app.models.recovery import RecoveryDrill, RecoveryPoint, ValidationResult
from app.models.user import AuditLog, User
from app.schemas.overview import (
    AuditLogResponse,
    OverviewApplicationSummary,
    OverviewDrillSummary,
    OverviewIncidentSummary,
    OverviewSummaryResponse,
)


async def get_overview_summary(db: AsyncSession) -> OverviewSummaryResponse:
    """Compute genuine posture counts and recent activity directly from PostgreSQL."""
    apps_res = await db.execute(
        select(Application)
        .options(
            selectinload(Application.components),
            selectinload(Application.contracts).selectinload(RecoveryContract.versions),
            selectinload(Application.recovery_points),
        )
        .order_by(Application.name)
    )
    apps = list(apps_res.scalars().all())
    app_names: dict[uuid.UUID, str] = {a.id: a.name for a in apps}

    drills_res = await db.execute(
        select(RecoveryDrill).order_by(desc(RecoveryDrill.created_at))
    )
    drills = list(drills_res.scalars().all())

    rps_res = await db.execute(select(RecoveryPoint))
    rps = list(rps_res.scalars().all())
    rp_names: dict[uuid.UUID, str] = {rp.id: rp.backup_name for rp in rps}

    incidents_res = await db.execute(
        select(IncidentCase)
        .options(selectinload(IncidentCase.affected_components))
        .order_by(desc(IncidentCase.created_at))
    )
    incidents = list(incidents_res.scalars().all())

    reports_res = await db.execute(select(EvidenceReport.id))
    total_reports = len(reports_res.all())

    fail_res = await db.execute(
        select(ValidationResult.id).where(ValidationResult.outcome == "FAIL")
    )
    failed_findings_count = len(fail_res.all())

    total_contracts = 0
    approved_versions = 0
    for app in apps:
        total_contracts += len(app.contracts)
        for contract in app.contracts:
            approved_versions += sum(
                1
                for v in contract.versions
                if v.approval_status == "approved" and not v.is_revoked
            )

    taint_counts: dict[str, int] = {}
    for rp in rps:
        taint_counts[rp.taint_status] = taint_counts.get(rp.taint_status, 0) + 1

    decision_counts: dict[str, int] = {
        "ACCEPT": 0,
        "REJECT": 0,
        "MANUAL_REVIEW": 0,
        "PENDING": 0,
    }
    latest_drill_by_app: dict[uuid.UUID, RecoveryDrill] = {}
    latest_accept_rto: int | None = None
    latest_accept_rpo: int | None = None

    for drill in drills:
        if drill.application_id not in latest_drill_by_app:
            latest_drill_by_app[drill.application_id] = drill
        dec = drill.decision or "PENDING"
        decision_counts[dec] = decision_counts.get(dec, 0) + 1
        if drill.decision == "ACCEPT":
            if latest_accept_rto is None and drill.actual_rto_seconds is not None:
                latest_accept_rto = drill.actual_rto_seconds
            if latest_accept_rpo is None and drill.actual_rpo_seconds is not None:
                latest_accept_rpo = drill.actual_rpo_seconds

    app_readiness: list[OverviewApplicationSummary] = []
    for app in apps:
        latest_version = None
        for c in app.contracts:
            if c.versions:
                latest_version = max(c.versions, key=lambda v: v.version_number)
                break
        sorted_rps = sorted(
            app.recovery_points, key=lambda r: r.backup_created_at, reverse=True
        )
        latest_rp = sorted_rps[0] if sorted_rps else None
        latest_drill = latest_drill_by_app.get(app.id)

        app_readiness.append(
            OverviewApplicationSummary(
                application_id=app.id,
                name=app.name,
                criticality=app.criticality,
                source_namespace=app.source_namespace,
                component_count=len(app.components),
                active_contract_version=latest_version.version_number if latest_version else None,
                contract_approval_status=latest_version.approval_status if latest_version else None,
                recovery_point_count=len(app.recovery_points),
                latest_backup_name=latest_rp.backup_name if latest_rp else None,
                latest_backup_at=latest_rp.backup_created_at if latest_rp else None,
                latest_taint_status=latest_rp.taint_status if latest_rp else None,
                latest_drill_id=latest_drill.id if latest_drill else None,
                latest_drill_status=latest_drill.status if latest_drill else None,
                latest_drill_decision=latest_drill.decision if latest_drill else None,
                latest_rto_seconds=latest_drill.actual_rto_seconds if latest_drill else None,
                latest_rpo_seconds=latest_drill.actual_rpo_seconds if latest_drill else None,
                last_tested_at=(
                    latest_drill.completed_at
                    if latest_drill and latest_drill.completed_at
                    else (latest_rp.last_tested_at if latest_rp else None)
                ),
            )
        )

    recent_drills = [
        OverviewDrillSummary(
            drill_id=d.id,
            application_id=d.application_id,
            application_name=app_names.get(d.application_id, "unknown"),
            backup_name=rp_names.get(d.recovery_point_id),
            status=d.status,
            decision=d.decision,
            actual_rto_seconds=d.actual_rto_seconds,
            actual_rpo_seconds=d.actual_rpo_seconds,
            target_namespace=d.target_namespace,
            created_at=d.created_at,
            completed_at=d.completed_at,
        )
        for d in drills[:10]
    ]

    open_incidents = sum(1 for inc in incidents if inc.status != "resolved")
    recent_incidents = [
        OverviewIncidentSummary(
            incident_id=inc.id,
            title=inc.title,
            category=inc.category,
            status=inc.status,
            timing_confidence=inc.timing_confidence,
            affected_component_count=len(inc.affected_components),
            created_at=inc.created_at,
        )
        for inc in incidents[:10]
    ]

    return OverviewSummaryResponse(
        total_applications=len(apps),
        total_contracts=total_contracts,
        approved_contract_versions=approved_versions,
        total_recovery_points=len(rps),
        recovery_points_by_taint=taint_counts,
        total_drills=len(drills),
        drills_by_decision=decision_counts,
        open_incidents=open_incidents,
        total_evidence_reports=total_reports,
        latest_verified_rto_seconds=latest_accept_rto,
        latest_verified_rpo_seconds=latest_accept_rpo,
        critical_or_failed_findings=failed_findings_count,
        application_readiness=app_readiness,
        recent_drills=recent_drills,
        recent_incidents=recent_incidents,
    )


async def list_audit_logs(
    db: AsyncSession,
    *,
    limit: int = 100,
    action_prefix: str | None = None,
) -> list[AuditLogResponse]:
    """Return immutable audit log records with resolved user email."""
    stmt = (
        select(AuditLog, User.email)
        .outerjoin(User, AuditLog.user_id == User.id)
        .order_by(desc(AuditLog.created_at))
        .limit(limit)
    )
    if action_prefix:
        stmt = stmt.where(AuditLog.action.startswith(action_prefix))

    res = await db.execute(stmt)
    rows = res.all()
    return [
        AuditLogResponse(
            id=log.id,
            user_id=log.user_id,
            user_email=email,
            action=log.action,
            resource_type=log.resource_type,
            resource_id=log.resource_id,
            context=dict(log.context or {}),
            created_at=log.created_at,
        )
        for log, email in rows
    ]
