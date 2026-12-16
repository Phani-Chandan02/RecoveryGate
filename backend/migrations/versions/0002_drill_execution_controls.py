"""Add execution control columns (timeout, retries, cleanup flag) to recovery_drills.

Revision ID: 0002_drill_execution_controls
Revises: 0001_initial_schema
Create Date: 2026-12-16
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_drill_execution_controls"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "recovery_drills",
        sa.Column(
            "timeout_seconds",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("600"),
        ),
    )
    op.add_column(
        "recovery_drills",
        sa.Column(
            "max_retries",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("2"),
        ),
    )
    op.add_column(
        "recovery_drills",
        sa.Column(
            "retry_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column(
        "recovery_drills",
        sa.Column(
            "cleanup_after_drill",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
    )


def downgrade() -> None:
    op.drop_column("recovery_drills", "cleanup_after_drill")
    op.drop_column("recovery_drills", "retry_count")
    op.drop_column("recovery_drills", "max_retries")
    op.drop_column("recovery_drills", "timeout_seconds")
