"""RecoveryContract and ContractVersion ORM models."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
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


class RecoveryContract(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Logical Recovery Contract header belonging to an Application."""

    __tablename__ = "recovery_contracts"
    __table_args__ = (
        UniqueConstraint("application_id", "name", name="uq_application_contract_name"),
    )

    application_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("applications.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="draft")
    active_version: Mapped[int | None] = mapped_column(Integer, nullable=True)

    application: Mapped[Application] = relationship(
        back_populates="contracts"
    )
    versions: Mapped[list[ContractVersion]] = relationship(
        back_populates="contract",
        cascade="all, delete-orphan",
        order_by="ContractVersion.version_number",
    )


class ContractVersion(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Immutable versioned Recovery Contract record with attestation metadata."""

    __tablename__ = "contract_versions"
    __table_args__ = (
        UniqueConstraint("contract_id", "version_number", name="uq_contract_version_number"),
    )

    contract_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("recovery_contracts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    raw_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    content: Mapped[JSONDict] = mapped_column(JSONType, nullable=False)
    canonicalization_version: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="recoverygate-canonical-v1",
    )
    content_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    signer_key_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approval_status: Mapped[str] = mapped_column(String(32), nullable=False, default="draft")
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    contract: Mapped[RecoveryContract] = relationship(back_populates="versions")
