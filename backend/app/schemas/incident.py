"""Pydantic v2 API schemas for Incident Workspace, Blast Radius, and Recovery Plans."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

TimingConfidence = Literal["CONFIRMED", "ESTIMATED", "UNKNOWN"]
CompromiseStatus = Literal["affected", "compromised", "suspected", "contained"]


class AffectedComponentInput(BaseModel):
    component_id: uuid.UUID
    compromise_status: CompromiseStatus = "compromised"
    notes: str | None = Field(default=None, max_length=1000)


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    category: str = Field(min_length=2, max_length=64)
    earliest_compromise_at: datetime | None = None
    compromise_window_end: datetime | None = None
    timing_confidence: TimingConfidence = "UNKNOWN"
    affected_components: list[AffectedComponentInput] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_window_order(self) -> IncidentCreateRequest:
        if (
            self.earliest_compromise_at is not None
            and self.compromise_window_end is not None
            and self.compromise_window_end < self.earliest_compromise_at
        ):
            raise ValueError("compromise_window_end must not precede earliest_compromise_at")
        return self


class AffectedComponentsUpdateRequest(BaseModel):
    components: list[AffectedComponentInput] = Field(min_length=1)


class AffectedComponentResponse(BaseModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    component_id: uuid.UUID
    component_name: str
    application_id: uuid.UUID
    application_name: str
    compromise_status: str
    notes: str | None


class RecoveryPlanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    graph_snapshot_hash: str
    ordered_steps: list[dict[str, Any]]
    quarantine_actions: list[dict[str, Any]]
    credential_rotations: list[dict[str, Any]]
    taint_classifications: dict[str, Any]
    generated_at: datetime


class IncidentResponse(BaseModel):
    id: uuid.UUID
    title: str
    category: str
    status: str
    earliest_compromise_at: datetime | None
    compromise_window_end: datetime | None
    timing_confidence: str
    created_by: uuid.UUID | None
    created_at: datetime
    affected_components: list[AffectedComponentResponse] = Field(default_factory=list)


class TaintAssessmentOut(BaseModel):
    recovery_point_id: str
    application_id: str
    backup_name: str
    backup_created_at: str
    taint_status: str
    last_drill_decision: str | None
    reason: str


class IncidentDetailResponse(BaseModel):
    incident: IncidentResponse
    tainted_recovery_points: list[TaintAssessmentOut] = Field(default_factory=list)
    recovery_plans: list[RecoveryPlanResponse] = Field(default_factory=list)


class GraphNodeOut(BaseModel):
    node_id: str
    label: str
    node_kind: str
    application_id: str | None = None
    application_name: str | None = None
    criticality: str | None = None
    component_type: str | None = None
    namespace: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdgeOut(BaseModel):
    source: str
    target: str
    relation: str
    layer: str
    confidence: str
    evidence_ref: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class ExposurePathOut(BaseModel):
    source_node: str
    target_node: str
    target_label: str
    target_kind: str
    hops: list[dict[str, str]]
    overall_confidence: str
    path_nature: str
    reason: str


class BlastRadiusResponse(BaseModel):
    incident_id: uuid.UUID
    graph_snapshot_hash: str
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    compromised_node_ids: list[str]
    downstream_impacted_components: list[dict[str, Any]]
    exposure_paths: list[ExposurePathOut]
    secrets_to_rotate: list[dict[str, Any]]
    shared_volumes: list[dict[str, Any]]
    service_account_findings: list[dict[str, Any]]
    recovery_point_classifications: list[TaintAssessmentOut]
    disclaimer: str
