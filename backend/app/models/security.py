"""Security extension models: PvcBaseline, AttestationChallenge, SecretFingerprint."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.types import CreatedAtMixin, JSONDict, JSONList, JSONType, UUIDPrimaryKeyMixin


class PvcBaseline(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Approved Merkle-tree filesystem baseline for Add-On 1 PVC forensics."""

    __tablename__ = "pvc_baselines"
    __table_args__ = (
        UniqueConstraint("application_id", "policy_id", "version", name="uq_pvc_baseline_ver"),
    )

    application_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    pvc_name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(128), nullable=False)
    manifest_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    signer_key_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approval_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    excluded_paths: Mapped[JSONList] = mapped_column(JSONType, nullable=False, default=list)
    file_tree_metadata: Mapped[JSONDict] = mapped_column(JSONType, nullable=False, default=dict)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AttestationChallenge(UUIDPrimaryKeyMixin, Base):
    """Single-use anti-replay challenge bound to Kubernetes UIDs (Add-On 2)."""

    __tablename__ = "attestation_challenges"
    __table_args__ = (
        Index("ix_attestation_drill_status", "drill_id", "status"),
    )

    drill_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("recovery_drills.id", ondelete="CASCADE"),
        nullable=False,
    )
    nonce: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    contract_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("contract_versions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    restore_uid: Mapped[str] = mapped_column(String(128), nullable=False)
    namespace_uid: Mapped[str] = mapped_column(String(128), nullable=False)
    pvc_uids: Mapped[JSONList] = mapped_column(JSONType, nullable=False, default=list)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="issued")


class SecretFingerprint(UUIDPrimaryKeyMixin, Base):
    """Keyed HMAC-SHA256 Secret metadata (NEVER stores plaintext Secret values or HMAC keys)."""

    __tablename__ = "secret_fingerprints"
    __table_args__ = (
        Index(
            "ix_secret_fp_lookup",
            "application_id",
            "cluster_id",
            "namespace",
            "secret_name",
        ),
    )

    application_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"),
        nullable=False,
    )
    cluster_id: Mapped[str] = mapped_column(String(128), nullable=False)
    namespace: Mapped[str] = mapped_column(String(128), nullable=False)
    secret_name: Mapped[str] = mapped_column(String(128), nullable=False)
    secret_uid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    secret_type: Mapped[str] = mapped_column(String(128), nullable=False)
    hmac_key_id: Mapped[str] = mapped_column(String(128), nullable=False)
    fingerprint_hmac: Mapped[str] = mapped_column(String(128), nullable=False)
    key_names: Mapped[JSONList] = mapped_column(JSONType, nullable=False, default=list)
    rotation_status: Mapped[str] = mapped_column(String(32), nullable=False, default="baseline")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
