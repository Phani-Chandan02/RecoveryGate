"""Initial 19-table RecoveryGate database schema.

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-12-11
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_TYPE = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email"),
    )
    op.create_index(op.f("ix_users_email"), "users", ["email"], unique=True)

    op.create_table(
        "applications",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("criticality", sa.String(length=32), nullable=False),
        sa.Column("source_namespace", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
    op.create_index(op.f("ix_applications_name"), "applications", ["name"], unique=True)

    op.create_table(
        "incident_cases",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("earliest_compromise_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("compromise_window_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("timing_confidence", sa.String(length=32), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=True),
        sa.Column("context", JSONB_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_action_created", "audit_logs", ["action", "created_at"])
    op.create_index("ix_audit_logs_resource", "audit_logs", ["resource_type", "resource_id"])
    op.create_index(op.f("ix_audit_logs_user_id"), "audit_logs", ["user_id"])

    op.create_table(
        "application_components",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("component_type", sa.String(length=32), nullable=False),
        sa.Column("criticality", sa.String(length=32), nullable=False),
        sa.Column("namespace", sa.String(length=128), nullable=False),
        sa.Column("image_reference", sa.String(length=255), nullable=True),
        sa.Column("image_digest", sa.String(length=128), nullable=True),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("application_id", "name", name="uq_app_component_name"),
    )
    op.create_index(
        op.f("ix_application_components_application_id"),
        "application_components",
        ["application_id"],
    )

    op.create_table(
        "recovery_contracts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("active_version", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("application_id", "name", name="uq_application_contract_name"),
    )
    op.create_index(
        op.f("ix_recovery_contracts_application_id"),
        "recovery_contracts",
        ["application_id"],
    )

    op.create_table(
        "recovery_points",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("backup_name", sa.String(length=255), nullable=False),
        sa.Column("backup_uid", sa.String(length=128), nullable=True),
        sa.Column("storage_location", sa.String(length=128), nullable=False),
        sa.Column("backup_created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("taint_status", sa.String(length=64), nullable=False),
        sa.Column("last_drill_decision", sa.String(length=32), nullable=True),
        sa.Column("last_tested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("metadata_json", JSONB_TYPE, nullable=False),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("application_id", "backup_name", name="uq_app_backup_name"),
    )
    op.create_index(
        "ix_recovery_points_app_created",
        "recovery_points",
        ["application_id", "backup_created_at"],
    )

    op.create_table(
        "pvc_baselines",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("policy_id", sa.String(length=128), nullable=False),
        sa.Column("pvc_name", sa.String(length=128), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("merkle_root", sa.String(length=128), nullable=False),
        sa.Column("manifest_hash", sa.String(length=128), nullable=False),
        sa.Column("signature", sa.Text(), nullable=True),
        sa.Column("signer_key_id", sa.String(length=128), nullable=True),
        sa.Column("approval_status", sa.String(length=32), nullable=False),
        sa.Column("excluded_paths", JSONB_TYPE, nullable=False),
        sa.Column("file_tree_metadata", JSONB_TYPE, nullable=False),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("application_id", "policy_id", "version", name="uq_pvc_baseline_ver"),
    )
    op.create_index(op.f("ix_pvc_baselines_application_id"), "pvc_baselines", ["application_id"])

    op.create_table(
        "secret_fingerprints",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("cluster_id", sa.String(length=128), nullable=False),
        sa.Column("namespace", sa.String(length=128), nullable=False),
        sa.Column("secret_name", sa.String(length=128), nullable=False),
        sa.Column("secret_uid", sa.String(length=128), nullable=True),
        sa.Column("secret_type", sa.String(length=128), nullable=False),
        sa.Column("hmac_key_id", sa.String(length=128), nullable=False),
        sa.Column("fingerprint_hmac", sa.String(length=128), nullable=False),
        sa.Column("key_names", JSONB_TYPE, nullable=False),
        sa.Column("rotation_status", sa.String(length=32), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_secret_fp_lookup",
        "secret_fingerprints",
        ["application_id", "cluster_id", "namespace", "secret_name"],
    )

    op.create_table(
        "recovery_plans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("graph_snapshot_hash", sa.String(length=128), nullable=False),
        sa.Column("ordered_steps", JSONB_TYPE, nullable=False),
        sa.Column("quarantine_actions", JSONB_TYPE, nullable=False),
        sa.Column("credential_rotations", JSONB_TYPE, nullable=False),
        sa.Column("taint_classifications", JSONB_TYPE, nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incident_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_recovery_plans_incident_id"), "recovery_plans", ["incident_id"])

    op.create_table(
        "dependencies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("from_component_id", sa.Uuid(), nullable=False),
        sa.Column("to_component_id", sa.Uuid(), nullable=False),
        sa.Column("dependency_type", sa.String(length=64), nullable=False),
        sa.Column("confidence", sa.String(length=64), nullable=False),
        sa.Column("evidence_metadata", JSONB_TYPE, nullable=False),
        sa.ForeignKeyConstraint(
            ["from_component_id"], ["application_components.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["to_component_id"], ["application_components.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "from_component_id",
            "to_component_id",
            "dependency_type",
            name="uq_component_dependency_edge",
        ),
    )
    op.create_index(
        "ix_dependencies_from_to", "dependencies", ["from_component_id", "to_component_id"]
    )

    op.create_table(
        "incident_affected_components",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("component_id", sa.Uuid(), nullable=False),
        sa.Column("compromise_status", sa.String(length=32), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["component_id"], ["application_components.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(["incident_id"], ["incident_cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id", "component_id", name="uq_incident_component"),
    )
    op.create_index(
        op.f("ix_incident_affected_components_component_id"),
        "incident_affected_components",
        ["component_id"],
    )
    op.create_index(
        op.f("ix_incident_affected_components_incident_id"),
        "incident_affected_components",
        ["incident_id"],
    )

    op.create_table(
        "contract_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("contract_id", sa.Uuid(), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("raw_yaml", sa.Text(), nullable=False),
        sa.Column("content", JSONB_TYPE, nullable=False),
        sa.Column("canonicalization_version", sa.String(length=64), nullable=False),
        sa.Column("content_hash", sa.String(length=128), nullable=False),
        sa.Column("signature", sa.Text(), nullable=True),
        sa.Column("signer_key_id", sa.String(length=128), nullable=True),
        sa.Column("approval_status", sa.String(length=32), nullable=False),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_revoked", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["contract_id"], ["recovery_contracts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("contract_id", "version_number", name="uq_contract_version_number"),
    )
    op.create_index(
        op.f("ix_contract_versions_content_hash"), "contract_versions", ["content_hash"]
    )
    op.create_index(op.f("ix_contract_versions_contract_id"), "contract_versions", ["contract_id"])

    op.create_table(
        "recovery_drills",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("application_id", sa.Uuid(), nullable=False),
        sa.Column("contract_version_id", sa.Uuid(), nullable=False),
        sa.Column("recovery_point_id", sa.Uuid(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("rq_job_id", sa.String(length=128), nullable=True),
        sa.Column("target_namespace", sa.String(length=128), nullable=False),
        sa.Column("target_namespace_uid", sa.String(length=128), nullable=True),
        sa.Column("velero_restore_name", sa.String(length=255), nullable=True),
        sa.Column("velero_restore_uid", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=True),
        sa.Column("decision_explanation", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("actual_rto_seconds", sa.Integer(), nullable=True),
        sa.Column("actual_rpo_seconds", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["application_id"], ["applications.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["contract_version_id"], ["contract_versions.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["recovery_point_id"], ["recovery_points.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key"),
    )
    op.create_index(
        "ix_recovery_drills_app_status", "recovery_drills", ["application_id", "status"]
    )

    op.create_table(
        "attestation_challenges",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("drill_id", sa.Uuid(), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("contract_version_id", sa.Uuid(), nullable=False),
        sa.Column("restore_uid", sa.String(length=128), nullable=False),
        sa.Column("namespace_uid", sa.String(length=128), nullable=False),
        sa.Column("pvc_uids", JSONB_TYPE, nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(
            ["contract_version_id"], ["contract_versions.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["drill_id"], ["recovery_drills.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("nonce"),
    )
    op.create_index(
        "ix_attestation_drill_status", "attestation_challenges", ["drill_id", "status"]
    )

    op.create_table(
        "drill_steps",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("drill_id", sa.Uuid(), nullable=False),
        sa.Column("step_name", sa.String(length=128), nullable=False),
        sa.Column("step_order", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("details", JSONB_TYPE, nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["drill_id"], ["recovery_drills.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_drill_steps_drill_order", "drill_steps", ["drill_id", "step_order"])

    op.create_table(
        "validation_results",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("drill_id", sa.Uuid(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("validator_name", sa.String(length=128), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("failure_code", sa.String(length=128), nullable=True),
        sa.Column("mandatory", sa.Boolean(), nullable=False),
        sa.Column("findings", JSONB_TYPE, nullable=False),
        sa.Column("evidence_ref", sa.String(length=255), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["drill_id"], ["recovery_drills.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_validation_results_drill_cat", "validation_results", ["drill_id", "category"]
    )

    op.create_table(
        "recovery_metrics",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("drill_id", sa.Uuid(), nullable=False),
        sa.Column("restore_duration_seconds", sa.Integer(), nullable=True),
        sa.Column("validation_duration_seconds", sa.Integer(), nullable=True),
        sa.Column("pvc_scan_duration_seconds", sa.Integer(), nullable=True),
        sa.Column("network_probe_duration_seconds", sa.Integer(), nullable=True),
        sa.Column("total_rto_seconds", sa.Integer(), nullable=True),
        sa.Column("rpo_seconds", sa.Integer(), nullable=True),
        sa.Column("cpu_millicores_peak", sa.Float(), nullable=True),
        sa.Column("memory_mib_peak", sa.Float(), nullable=True),
        sa.Column("storage_bytes", sa.BigInteger(), nullable=True),
        sa.Column("extra_metrics", JSONB_TYPE, nullable=False),
        sa.ForeignKeyConstraint(["drill_id"], ["recovery_drills.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("drill_id"),
    )

    op.create_table(
        "evidence_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("drill_id", sa.Uuid(), nullable=False),
        sa.Column("report_hash_sha256", sa.String(length=128), nullable=False),
        sa.Column("signature_ed25519", sa.Text(), nullable=False),
        sa.Column("signer_key_id", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("decision_explanation", sa.Text(), nullable=False),
        sa.Column("json_report", JSONB_TYPE, nullable=False),
        sa.Column("html_report_path", sa.Text(), nullable=True),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["drill_id"], ["recovery_drills.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("drill_id"),
    )
    op.create_index(
        op.f("ix_evidence_reports_report_hash_sha256"),
        "evidence_reports",
        ["report_hash_sha256"],
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_evidence_reports_report_hash_sha256"), table_name="evidence_reports")
    op.drop_table("evidence_reports")
    op.drop_table("recovery_metrics")
    op.drop_index("ix_validation_results_drill_cat", table_name="validation_results")
    op.drop_table("validation_results")
    op.drop_index("ix_drill_steps_drill_order", table_name="drill_steps")
    op.drop_table("drill_steps")
    op.drop_index("ix_attestation_drill_status", table_name="attestation_challenges")
    op.drop_table("attestation_challenges")
    op.drop_index("ix_recovery_drills_app_status", table_name="recovery_drills")
    op.drop_table("recovery_drills")
    op.drop_index(op.f("ix_contract_versions_contract_id"), table_name="contract_versions")
    op.drop_index(op.f("ix_contract_versions_content_hash"), table_name="contract_versions")
    op.drop_table("contract_versions")
    op.drop_index(
        op.f("ix_incident_affected_components_incident_id"),
        table_name="incident_affected_components",
    )
    op.drop_index(
        op.f("ix_incident_affected_components_component_id"),
        table_name="incident_affected_components",
    )
    op.drop_table("incident_affected_components")
    op.drop_index("ix_dependencies_from_to", table_name="dependencies")
    op.drop_table("dependencies")
    op.drop_index(op.f("ix_recovery_plans_incident_id"), table_name="recovery_plans")
    op.drop_table("recovery_plans")
    op.drop_index("ix_secret_fp_lookup", table_name="secret_fingerprints")
    op.drop_table("secret_fingerprints")
    op.drop_index(op.f("ix_pvc_baselines_application_id"), table_name="pvc_baselines")
    op.drop_table("pvc_baselines")
    op.drop_index("ix_recovery_points_app_created", table_name="recovery_points")
    op.drop_table("recovery_points")
    op.drop_index(op.f("ix_recovery_contracts_application_id"), table_name="recovery_contracts")
    op.drop_table("recovery_contracts")
    op.drop_index(
        op.f("ix_application_components_application_id"), table_name="application_components"
    )
    op.drop_table("application_components")
    op.drop_index(op.f("ix_audit_logs_user_id"), table_name="audit_logs")
    op.drop_index("ix_audit_logs_resource", table_name="audit_logs")
    op.drop_index("ix_audit_logs_action_created", table_name="audit_logs")
    op.drop_table("audit_logs")
    op.drop_table("incident_cases")
    op.drop_index(op.f("ix_applications_name"), table_name="applications")
    op.drop_table("applications")
    op.drop_index(op.f("ix_users_email"), table_name="users")
    op.drop_table("users")
