"""RecoveryPoint, RecoveryDrill, DrillStep, ValidationResult, and RecoveryMetric models."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.types import CreatedAtMixin, JSONDict, JSONType, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.application import Application


class RecoveryPoint(UUIDPrimaryKeyMixin, Base):
    """Backup / recovery point synchronized from a RecoveryProvider (e.g. Velero)."""

    __tablename__ = "recovery_points"
    __table_args__ = (
        UniqueConstraint("application_id", "backup_name", name="uq_app_backup_name"),
        Index("ix_recovery_points_app_created", "application_id", "backup_created_at"),
    )

    application_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False, default="velero")
    backup_name: Mapped[str] = mapped_column(String(255), nullable=False)
    backup_uid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    storage_location: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    backup_created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(64), nullable=False)
    taint_status: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    last_drill_decision: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_json: Mapped[JSONDict] = mapped_column(JSONType, nullable=False, default=dict)

    application: Mapped[Application] = relationship(
        back_populates="recovery_points"
    )


class RecoveryDrill(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Execution record for an isolated recovery drill."""

    __tablename__ = "recovery_drills"
    __table_args__ = (
        Index("ix_recovery_drills_app_status", "application_id", "status"),
    )

    application_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"),
        nullable=False,
    )
    contract_version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("contract_versions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    recovery_point_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("recovery_points.id", ondelete="RESTRICT"),
        nullable=False,
    )
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    rq_job_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    target_namespace: Mapped[str] = mapped_column(String(128), nullable=False)
    target_namespace_uid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    velero_restore_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    velero_restore_uid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=600)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cleanup_after_drill: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    decision: Mapped[str | None] = mapped_column(String(32), nullable=True)
    decision_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    actual_rto_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    actual_rpo_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    steps: Mapped[list[DrillStep]] = relationship(
        back_populates="drill",
        cascade="all, delete-orphan",
        order_by="DrillStep.step_order",
    )
    validations: Mapped[list[ValidationResult]] = relationship(
        back_populates="drill",
        cascade="all, delete-orphan",
    )
    metrics: Mapped[RecoveryMetric | None] = relationship(
        back_populates="drill",
        cascade="all, delete-orphan",
        uselist=False,
    )


class DrillStep(UUIDPrimaryKeyMixin, Base):
    """Ordered lifecycle step recorded during a recovery drill."""

    __tablename__ = "drill_steps"
    __table_args__ = (
        Index("ix_drill_steps_drill_order", "drill_id", "step_order"),
    )

    drill_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("recovery_drills.id", ondelete="CASCADE"),
        nullable=False,
    )
    step_name: Mapped[str] = mapped_column(String(128), nullable=False)
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[JSONDict] = mapped_column(JSONType, nullable=False, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    drill: Mapped[RecoveryDrill] = relationship(back_populates="steps")


class ValidationResult(UUIDPrimaryKeyMixin, Base):
    """Per-check outcome (PASS/FAIL/UNKNOWN/ERROR) with evidence reference."""

    __tablename__ = "validation_results"
    __table_args__ = (
        Index("ix_validation_results_drill_cat", "drill_id", "category"),
    )

    drill_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("recovery_drills.id", ondelete="CASCADE"),
        nullable=False,
    )
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    validator_name: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    failure_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    mandatory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    findings: Mapped[JSONDict] = mapped_column(JSONType, nullable=False, default=dict)
    evidence_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    drill: Mapped[RecoveryDrill] = relationship(back_populates="validations")


class RecoveryMetric(UUIDPrimaryKeyMixin, Base):
    """Timing and resource telemetry collected during a recovery drill."""

    __tablename__ = "recovery_metrics"

    drill_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("recovery_drills.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    restore_duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    validation_duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pvc_scan_duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    network_probe_duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_rto_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rpo_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cpu_millicores_peak: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_mib_peak: Mapped[float | None] = mapped_column(Float, nullable=True)
    storage_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    extra_metrics: Mapped[JSONDict] = mapped_column(JSONType, nullable=False, default=dict)

    drill: Mapped[RecoveryDrill] = relationship(back_populates="metrics")
