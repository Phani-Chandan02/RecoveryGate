"""EvidenceReport ORM model."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.types import JSONDict, JSONType, UUIDPrimaryKeyMixin


class EvidenceReport(UUIDPrimaryKeyMixin, Base):
    """Cryptographically hashed and signed recovery assurance report."""

    __tablename__ = "evidence_reports"

    drill_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("recovery_drills.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    report_hash_sha256: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    signature_ed25519: Mapped[str] = mapped_column(Text, nullable=False)
    signer_key_id: Mapped[str] = mapped_column(String(128), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    decision_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    json_report: Mapped[JSONDict] = mapped_column(JSONType, nullable=False)
    html_report_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
