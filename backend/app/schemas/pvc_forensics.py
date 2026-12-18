"""Pydantic v2 REST schemas for Add-On 1 PVC Forensics Baselines."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class FileEntryIn(BaseModel):
    """Manifest entry submitted when generating a baseline outside live Job mode."""

    path: str = Field(min_length=1, max_length=1024)
    file_type: Literal["file", "dir", "symlink", "other"] = "file"
    size: int = Field(default=0, ge=0)
    mode: str = Field(default="0644", pattern=r"^[0-7]{3,4}$")
    uid: int = Field(default=0, ge=0)
    gid: int = Field(default=0, ge=0)
    sha256: str | None = None
    symlink_target: str | None = None
    is_elf: bool = False
    hardlink_group: str | None = None


class PvcBaselineCreateRequest(BaseModel):
    """Generate a versioned Merkle-tree baseline from entries or a cleanroom PVC."""

    policy_id: str = Field(min_length=1, max_length=128)
    pvc_name: str = Field(min_length=1, max_length=128)
    excluded_paths: list[str] = Field(default_factory=list)
    entries: list[FileEntryIn] | None = None
    capture_from_cluster: bool = False
    inspection_namespace: str | None = Field(default=None, min_length=1, max_length=128)


class PvcBaselineCanonicalResponse(BaseModel):
    baseline_id: uuid.UUID
    policy_id: str
    pvc_name: str
    version: int
    canonicalization_version: str
    merkle_root: str
    manifest_hash: str
    canonical_payload_utf8: str


class PvcBaselineApproveRequest(BaseModel):
    signer_key_id: str = Field(min_length=1, max_length=128)
    signature_b64: str = Field(min_length=1)


class PvcBaselineResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    policy_id: str
    pvc_name: str
    version: int
    merkle_root: str
    manifest_hash: str
    signature: str | None
    signer_key_id: str | None
    approval_status: str
    excluded_paths: list[str]
    file_tree_metadata: dict[str, Any]
    approved_by: uuid.UUID | None
    approved_at: datetime | None
    created_at: datetime
