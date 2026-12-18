"""Evidence report API schemas."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class EvidenceReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    drill_id: uuid.UUID
    report_hash_sha256: str
    signature_ed25519: str
    signer_key_id: str
    decision: str
    decision_explanation: str
    json_report: dict[str, Any]
    html_report_path: str | None
    generated_at: datetime


class EvidenceReportVerifyResponse(BaseModel):
    report_id: uuid.UUID
    drill_id: uuid.UUID
    verified: bool
    hash_valid: bool
    signature_valid: bool
    recomputed_hash_sha256: str
    signer_key_id: str
    decision: str
    message: str
