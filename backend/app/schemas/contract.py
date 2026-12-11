"""Recovery Contract REST API Pydantic schemas."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ContractCreateRequest(BaseModel):
    application_id: uuid.UUID
    name: str = Field(min_length=1, max_length=128)
    raw_yaml: str = Field(min_length=1)


class ContractValidateRequest(BaseModel):
    raw_yaml: str = Field(min_length=1)


class ContractValidationErrorOut(BaseModel):
    field_path: str
    message: str
    error_type: str


class PlannedCheckOut(BaseModel):
    category: str
    check_name: str
    mandatory: bool
    enabled: bool
    status_hint: str


class ContractValidateResponse(BaseModel):
    valid: bool
    schema_version: str | None = None
    content_hash: str | None = None
    canonicalization_version: str = "recoverygate-canonical-v1"
    recovery_order: list[str] = Field(default_factory=list)
    planned_checks: list[PlannedCheckOut] = Field(default_factory=list)
    errors: list[ContractValidationErrorOut] = Field(default_factory=list)


class ContractCanonicalResponse(BaseModel):
    contract_id: uuid.UUID
    version_number: int
    canonicalization_version: str
    content_hash: str
    canonical_payload_utf8: str


class ContractApproveRequest(BaseModel):
    signer_key_id: str = Field(min_length=1, max_length=128)
    signature_b64: str = Field(min_length=1)
    expires_at: datetime | None = None


class ContractRevokeRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class ContractVersionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    contract_id: uuid.UUID
    version_number: int
    schema_version: str
    raw_yaml: str
    content: dict[str, Any]
    canonicalization_version: str
    content_hash: str
    signature: str | None
    signer_key_id: str | None
    approval_status: str
    approved_by: uuid.UUID | None
    approved_at: datetime | None
    expires_at: datetime | None
    is_revoked: bool
    created_at: datetime


class ContractResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    name: str
    status: str
    active_version: int | None
    created_at: datetime
    versions: list[ContractVersionResponse] = Field(default_factory=list)
