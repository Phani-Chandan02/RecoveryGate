"""Pydantic v2 schemas for Executive Overview and Audit Log endpoints."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AuditLogResponse(BaseModel):
    """Immutable audit log entry without sensitive secrets."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID | None
    user_email: str | None = None
    action: str
    resource_type: str
    resource_id: str | None
    context: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class OverviewApplicationSummary(BaseModel):
    """Readiness posture row for a registered application."""

    application_id: uuid.UUID
    name: str
    criticality: str
    source_namespace: str
    component_count: int
    active_contract_version: int | None
    contract_approval_status: str | None
    recovery_point_count: int
    latest_backup_name: str | None
    latest_backup_at: datetime | None
    latest_taint_status: str | None
    latest_drill_id: uuid.UUID | None
    latest_drill_status: str | None
    latest_drill_decision: str | None
    latest_rto_seconds: int | None
    latest_rpo_seconds: int | None
    last_tested_at: datetime | None


class OverviewDrillSummary(BaseModel):
    """Summary of a recent recovery drill."""

    drill_id: uuid.UUID
    application_id: uuid.UUID
    application_name: str
    backup_name: str | None
    status: str
    decision: str | None
    actual_rto_seconds: int | None
    actual_rpo_seconds: int | None
    target_namespace: str
    created_at: datetime
    completed_at: datetime | None


class OverviewIncidentSummary(BaseModel):
    """Summary of an incident case for the overview workspace."""

    incident_id: uuid.UUID
    title: str
    category: str
    status: str
    timing_confidence: str
    affected_component_count: int
    created_at: datetime


class OverviewSummaryResponse(BaseModel):
    """Database-backed operational posture across RecoveryGate (never fabricated)."""

    total_applications: int
    total_contracts: int
    approved_contract_versions: int
    total_recovery_points: int
    recovery_points_by_taint: dict[str, int]
    total_drills: int
    drills_by_decision: dict[str, int]
    open_incidents: int
    total_evidence_reports: int
    latest_verified_rto_seconds: int | None
    latest_verified_rpo_seconds: int | None
    critical_or_failed_findings: int
    application_readiness: list[OverviewApplicationSummary]
    recent_drills: list[OverviewDrillSummary]
    recent_incidents: list[OverviewIncidentSummary]
