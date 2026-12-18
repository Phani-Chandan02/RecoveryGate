"""Pydantic v2 API schemas for Add-On 4 Secret Lineage Verification."""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class SecretFingerprintSyncRequest(BaseModel):
    cluster_id: str = Field(default="kind-recoverygate-source", min_length=1, max_length=128)


class SecretRotationApproveRequest(BaseModel):
    reason: str = Field(min_length=4, max_length=500)


class SecretFingerprintResponse(BaseModel):
    """Non-secret HMAC-SHA256 fingerprint record (never contains Secret values or HMAC keys)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    cluster_id: str
    namespace: str
    secret_name: str
    secret_uid: str | None
    secret_type: str
    hmac_key_id: str
    fingerprint_hmac: str
    key_names: list[str]
    rotation_status: str
    collected_at: datetime
