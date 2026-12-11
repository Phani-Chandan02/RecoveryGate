"""IncidentCase, IncidentAffectedComponent, and RecoveryPlan ORM models."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.types import CreatedAtMixin, JSONDict, JSONList, JSONType, UUIDPrimaryKeyMixin


class IncidentCase(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Operator-registered cyber disruption / recovery incident case."""

    __tablename__ = "incident_cases"

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    earliest_compromise_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    compromise_window_end: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    timing_confidence: Mapped[str] = mapped_column(String(32), nullable=False, default="UNKNOWN")
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    affected_components: Mapped[list[IncidentAffectedComponent]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )
    recovery_plans: Mapped[list[RecoveryPlan]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )


class IncidentAffectedComponent(UUIDPrimaryKeyMixin, Base):
    """Mapping between an IncidentCase and affected/compromised components."""

    __tablename__ = "incident_affected_components"
    __table_args__ = (
        UniqueConstraint("incident_id", "component_id", name="uq_incident_component"),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incident_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    component_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("application_components.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    compromise_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="affected",
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    incident: Mapped[IncidentCase] = relationship(back_populates="affected_components")


class RecoveryPlan(UUIDPrimaryKeyMixin, Base):
    """Explainable dependency-aware and quarantine-first recovery plan."""

    __tablename__ = "recovery_plans"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incident_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    graph_snapshot_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    ordered_steps: Mapped[JSONList] = mapped_column(JSONType, nullable=False, default=list)
    quarantine_actions: Mapped[JSONList] = mapped_column(JSONType, nullable=False, default=list)
    credential_rotations: Mapped[JSONList] = mapped_column(JSONType, nullable=False, default=list)
    taint_classifications: Mapped[JSONDict] = mapped_column(JSONType, nullable=False, default=dict)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    incident: Mapped[IncidentCase] = relationship(back_populates="recovery_plans")
