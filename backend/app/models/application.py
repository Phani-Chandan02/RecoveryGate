"""Application, Component, and Dependency ORM models."""
from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.types import CreatedAtMixin, JSONDict, JSONType, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.models.contract import RecoveryContract
    from app.models.recovery import RecoveryPoint


class Application(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Protected application registered in RecoveryGate."""

    __tablename__ = "applications"
    __table_args__ = (UniqueConstraint("name", name="applications_name_key"),)

    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    criticality: Mapped[str] = mapped_column(String(32), nullable=False)
    source_namespace: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    components: Mapped[list[ApplicationComponent]] = relationship(
        back_populates="application",
        cascade="all, delete-orphan",
    )
    contracts: Mapped[list[RecoveryContract]] = relationship(
        back_populates="application",
        cascade="all, delete-orphan",
    )
    recovery_points: Mapped[list[RecoveryPoint]] = relationship(
        back_populates="application",
        cascade="all, delete-orphan",
    )


class ApplicationComponent(UUIDPrimaryKeyMixin, Base):
    """Individual workload, database, or storage component of an application."""

    __tablename__ = "application_components"
    __table_args__ = (
        UniqueConstraint("application_id", "name", name="uq_app_component_name"),
    )

    application_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    component_type: Mapped[str] = mapped_column(String(32), nullable=False)
    criticality: Mapped[str] = mapped_column(String(32), nullable=False)
    namespace: Mapped[str] = mapped_column(String(128), nullable=False)
    image_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    image_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)

    application: Mapped[Application] = relationship(back_populates="components")
    outgoing_dependencies: Mapped[list[ComponentDependency]] = relationship(
        foreign_keys="ComponentDependency.from_component_id",
        back_populates="from_component",
        cascade="all, delete-orphan",
    )
    incoming_dependencies: Mapped[list[ComponentDependency]] = relationship(
        foreign_keys="ComponentDependency.to_component_id",
        back_populates="to_component",
        cascade="all, delete-orphan",
    )


class ComponentDependency(UUIDPrimaryKeyMixin, Base):
    """Directed dependency or trust/access edge between components."""

    __tablename__ = "dependencies"
    __table_args__ = (
        UniqueConstraint(
            "from_component_id",
            "to_component_id",
            "dependency_type",
            name="uq_component_dependency_edge",
        ),
        Index("ix_dependencies_from_to", "from_component_id", "to_component_id"),
    )

    from_component_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("application_components.id", ondelete="CASCADE"),
        nullable=False,
    )
    to_component_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("application_components.id", ondelete="CASCADE"),
        nullable=False,
    )
    dependency_type: Mapped[str] = mapped_column(String(64), nullable=False, default="DEPENDS_ON")
    confidence: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="CONFIGURATION_DERIVED",
    )
    evidence_metadata: Mapped[JSONDict] = mapped_column(JSONType, nullable=False, default=dict)

    from_component: Mapped[ApplicationComponent] = relationship(
        foreign_keys=[from_component_id],
        back_populates="outgoing_dependencies",
    )
    to_component: Mapped[ApplicationComponent] = relationship(
        foreign_keys=[to_component_id],
        back_populates="incoming_dependencies",
    )
