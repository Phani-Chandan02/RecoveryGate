"""Recovery Points and Recovery Drills Pydantic API schemas."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class BackupCreateRequest(BaseModel):
    backup_name: str = Field(
        min_length=3,
        max_length=63,
        pattern=r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$",
    )
    wait: bool = True


class RecoveryPointApproveRequest(BaseModel):
    reason: str = Field(min_length=4, max_length=500)


class RecoveryPointResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    provider: str
    backup_name: str
    backup_uid: str | None
    storage_location: str
    backup_created_at: datetime
    status: str
    taint_status: str
    last_drill_decision: str | None
    last_tested_at: datetime | None
    metadata_json: dict[str, Any]


class DrillCreateRequest(BaseModel):
    application_id: uuid.UUID
    contract_version_id: uuid.UUID
    recovery_point_id: uuid.UUID
    idempotency_key: str | None = Field(default=None, min_length=4, max_length=128)
    timeout_seconds: int = Field(default=600, ge=30, le=3600)
    max_retries: int = Field(default=2, ge=0, le=3)
    cleanup_after_drill: bool = True


class DrillStepResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    drill_id: uuid.UUID
    step_name: str
    step_order: int
    status: str
    details: dict[str, Any]
    started_at: datetime | None
    completed_at: datetime | None


class ValidationResultResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    drill_id: uuid.UUID
    category: str
    validator_name: str
    outcome: str
    failure_code: str | None
    mandatory: bool
    findings: dict[str, Any]
    evidence_ref: str
    executed_at: datetime


class RecoveryMetricResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    drill_id: uuid.UUID
    restore_duration_seconds: int | None
    validation_duration_seconds: int | None
    pvc_scan_duration_seconds: int | None
    network_probe_duration_seconds: int | None
    total_rto_seconds: int | None
    rpo_seconds: int | None
    cpu_millicores_peak: float | None
    memory_mib_peak: float | None
    storage_bytes: int | None
    extra_metrics: dict[str, Any]


class DrillResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    contract_version_id: uuid.UUID
    recovery_point_id: uuid.UUID
    idempotency_key: str
    rq_job_id: str | None
    target_namespace: str
    target_namespace_uid: str | None
    velero_restore_name: str | None
    velero_restore_uid: str | None
    status: str
    timeout_seconds: int = 600
    max_retries: int = 2
    retry_count: int = 0
    cleanup_after_drill: bool = True
    decision: str | None
    decision_explanation: str | None
    started_at: datetime | None
    completed_at: datetime | None
    actual_rto_seconds: int | None
    actual_rpo_seconds: int | None
    error_message: str | None
    created_at: datetime
    steps: list[DrillStepResponse] = Field(default_factory=list)


class DrillResultsResponse(BaseModel):
    drill: DrillResponse
    validations: list[ValidationResultResponse] = Field(default_factory=list)
    metrics: RecoveryMetricResponse | None = None
