"""Pydantic v2 schemas for Recovery Contract v1.0 and v2.0."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.planning.dependency_graph import ComponentNode, compute_recovery_order

CriticalityLevel = Literal["critical", "high", "medium", "low"]
ComponentType = Literal["database", "application", "cache", "storage", "proxy", "queue", "other"]
CheckType = Literal[
    "http_workflow",
    "repository_validation",
    "git_operation",
    "file_operation",
    "database_query",
]
PolicyAction = Literal["ACCEPT", "REJECT", "MANUAL_REVIEW"]


class StrictContractModel(BaseModel):
    """Base contract model forbidding unrecognised fields to catch schema typos."""

    model_config = ConfigDict(extra="forbid")


class ApplicationMetadata(StrictContractModel):
    """Application identity and business criticality."""

    name: str = Field(min_length=1, max_length=128)
    description: str | None = None
    criticality: CriticalityLevel


class RecoveryObjectives(StrictContractModel):
    """Target Recovery Time Objective and Recovery Point Objective in seconds."""

    rto_seconds: int = Field(ge=1)
    rpo_seconds: int = Field(ge=1)


class ComponentSpec(StrictContractModel):
    """Application component definition with dependencies and approved image."""

    name: str = Field(min_length=1, max_length=128)
    type: ComponentType
    criticality: CriticalityLevel
    namespace: str | None = None
    image_reference: str | None = None
    image_digest: str | None = None
    depends_on: list[str] = Field(default_factory=list)


class StorageRequirement(StrictContractModel):
    """Required persistent volume claim specification."""

    name: str = Field(min_length=1, max_length=128)
    namespace: str | None = None
    required: bool = True

    @model_validator(mode="before")
    @classmethod
    def coerce_string_entry(cls, value: Any) -> Any:
        if isinstance(value, str):
            return {"name": value, "required": True}
        return value


class StorageSection(StrictContractModel):
    """Storage validation rules."""

    required: list[StorageRequirement] = Field(default_factory=list)


class FunctionalCheckSpec(StrictContractModel):
    """Essential post-restore application workflow check."""

    id: str = Field(min_length=1, max_length=128)
    type: CheckType
    description: str | None = None
    required: bool = True
    endpoint: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)


class DataIntegritySection(BaseModel):
    """Database and persistent-data integrity assertions."""

    model_config = ConfigDict(extra="allow")

    database_checks: bool = True
    repository_integrity: bool = False
    expected_min_repositories: int | None = Field(default=None, ge=0)
    expected_min_posts: int | None = Field(default=None, ge=0)


class SecuritySection(StrictContractModel):
    """Core security validation requirements."""

    approved_image_required: bool = True
    enforce_non_root: bool = True
    require_network_policy: bool = True
    trivy_scan: bool = True
    cosign_verify: bool = False
    max_allowed_critical_cves: int | None = Field(default=None, ge=0)


class EvidenceSection(StrictContractModel):
    """Evidence generation requirements."""

    capture_restore_duration: bool = True
    capture_recovery_point: bool = True
    generate_signed_report: bool = True


# --- Adversarial Extension Sections (v2.0 / Part X) ---


class PvcBaselineRule(StrictContractModel):
    required: bool = True
    policy_id: str | None = None
    signed_manifest_required: bool = True
    baseline_manifest_hash: str | None = None


class PvcInspectionRule(StrictContractModel):
    read_only_mount_required: bool = True
    isolated_job_required: bool = True
    scan_file_hashes: bool = True
    scan_permissions: bool = True
    scan_ownership: bool = True
    detect_symlinks: bool = True


class PvcArtifactRules(StrictContractModel):
    forbid_unapproved_executables: bool = True
    verify_git_hooks_integrity: bool = False
    forbid_php_in_uploads: bool = False
    forbid_shell_scripts_in_uploads: bool = False
    excluded_paths: list[str] = Field(default_factory=list)


class PvcDecisionRules(StrictContractModel):
    unknown_baseline_action: PolicyAction = "MANUAL_REVIEW"
    invalid_baseline_action: PolicyAction = "REJECT"
    modified_critical_file_action: PolicyAction = "REJECT"


class PvcForensicsSection(StrictContractModel):
    enabled: bool = False
    baseline: PvcBaselineRule = Field(default_factory=PvcBaselineRule)
    inspection: PvcInspectionRule = Field(default_factory=PvcInspectionRule)
    artifact_rules: PvcArtifactRules = Field(default_factory=PvcArtifactRules)
    decision: PvcDecisionRules = Field(default_factory=PvcDecisionRules)


class AntiReplayRule(StrictContractModel):
    required: bool = True
    nonce_ttl_seconds: int = Field(default=600, ge=30, le=86400)
    bind_restore_uid: bool = True
    bind_namespace_uid: bool = True


class ContractAttestationSection(StrictContractModel):
    signature_required: bool = False
    algorithm: Literal["Ed25519"] = "Ed25519"
    approved_key_ids: list[str] = Field(default_factory=list)
    anti_replay: AntiReplayRule = Field(default_factory=AntiReplayRule)


class NetworkEnforcementRule(StrictContractModel):
    required: bool = True
    allowed_cni: list[str] = Field(default_factory=lambda: ["calico", "cilium"])


class NetworkIsolationRule(StrictContractModel):
    block_source_namespace_access: bool = True
    enforce_egress_restrictions: bool = True
    restrict_dns: bool = True
    restrict_kubernetes_api_access: bool = True


class ProbeProfileRule(StrictContractModel):
    name: str = "recovery-isolation-v1"
    lateral_canary_required: bool = True
    egress_sink_required: bool = True
    dns_sink_required: bool = True
    positive_controls_required: bool = True


class NetworkDecisionRules(StrictContractModel):
    prohibited_communication_action: PolicyAction = "REJECT"
    test_path_unavailable_action: PolicyAction = "MANUAL_REVIEW"
    unsupported_cni_action: PolicyAction = "MANUAL_REVIEW"


class NetworkContainmentSection(StrictContractModel):
    enabled: bool = False
    enforcement: NetworkEnforcementRule = Field(default_factory=NetworkEnforcementRule)
    isolation: NetworkIsolationRule = Field(default_factory=NetworkIsolationRule)
    probe_profile: ProbeProfileRule = Field(default_factory=ProbeProfileRule)
    positive_controls_required: bool = True
    decision: NetworkDecisionRules = Field(default_factory=NetworkDecisionRules)


class SecretReferenceRule(StrictContractModel):
    namespace: str
    name: str
    required: bool = True


class SecretFingerprintRule(StrictContractModel):
    algorithm: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    key_id: str = "recoverygate-fingerprint-key-v1"
    source_comparison_required: bool = True
    recovery_comparison_required: bool = True


class TlsValidationRule(StrictContractModel):
    verify_expiration: bool = True
    verify_certificate_chain: bool = True
    require_matching_private_key: bool = True
    minimum_rsa_bits: int = Field(default=2048, ge=2048)
    minimum_ecdsa_curve: str = "P-256"


class SecretConfigRule(StrictContractModel):
    detect_plaintext_credentials: bool = True
    require_secret_references: bool = True


class KmsValidationRule(StrictContractModel):
    verify_reference_access: bool = False
    canary_decryption_test: bool = False


class SecretDecisionRules(StrictContractModel):
    missing_required_secret_action: PolicyAction = "REJECT"
    fingerprint_mismatch_action: PolicyAction = "MANUAL_REVIEW"
    expired_certificate_action: PolicyAction = "REJECT"
    inaccessible_kms_key_action: PolicyAction = "REJECT"
    plaintext_credential_action: PolicyAction = "REJECT"


class SecretLineageSection(StrictContractModel):
    enabled: bool = False
    required_references: list[SecretReferenceRule] = Field(default_factory=list)
    fingerprint: SecretFingerprintRule = Field(default_factory=SecretFingerprintRule)
    tls: TlsValidationRule = Field(default_factory=TlsValidationRule)
    configuration: SecretConfigRule = Field(default_factory=SecretConfigRule)
    kms: KmsValidationRule = Field(default_factory=KmsValidationRule)
    decision: SecretDecisionRules = Field(default_factory=SecretDecisionRules)


class BlastRadiusSection(StrictContractModel):
    enabled: bool = False
    inspect_service_accounts: bool = True
    inspect_secret_mounts: bool = True
    inspect_shared_volumes: bool = True
    inspect_network_relationships: bool = True
    quarantine_first: bool = True
    mark_post_compromise_backups: bool = True


class RecoveryContractDocument(StrictContractModel):
    """Top-level validated Recovery Contract document (v1.0 & v2.0)."""

    contract_version: Literal["1.0", "2.0"]
    application: ApplicationMetadata
    recovery_objectives: RecoveryObjectives
    components: list[ComponentSpec] = Field(min_length=1)
    storage: StorageSection = Field(default_factory=StorageSection)
    functional_checks: list[FunctionalCheckSpec] = Field(default_factory=list)
    data_integrity: DataIntegritySection = Field(default_factory=DataIntegritySection)
    security: SecuritySection = Field(default_factory=SecuritySection)
    evidence: EvidenceSection = Field(default_factory=EvidenceSection)

    # Part X Extensions (optional, backward-compatible)
    pvc_forensics: PvcForensicsSection = Field(default_factory=PvcForensicsSection)
    contract_attestation: ContractAttestationSection = Field(
        default_factory=ContractAttestationSection
    )
    network_containment: NetworkContainmentSection = Field(
        default_factory=NetworkContainmentSection
    )
    secret_lineage: SecretLineageSection = Field(default_factory=SecretLineageSection)
    blast_radius: BlastRadiusSection = Field(default_factory=BlastRadiusSection)

    @model_validator(mode="after")
    def validate_graph_and_ids(self) -> RecoveryContractDocument:
        seen_components: set[str] = set()
        for comp in self.components:
            if comp.name in seen_components:
                raise ValueError(f"Duplicate component name '{comp.name}'")
            seen_components.add(comp.name)

        seen_checks: set[str] = set()
        for check in self.functional_checks:
            if check.id in seen_checks:
                raise ValueError(f"Duplicate functional check id '{check.id}'")
            seen_checks.add(check.id)

        nodes = [
            ComponentNode(
                name=c.name,
                criticality=c.criticality,
                component_type=c.type,
                depends_on=tuple(c.depends_on),
            )
            for c in self.components
        ]
        # Raises ValueError / DependencyCycleError if invalid refs or cycles exist.
        compute_recovery_order(nodes)
        return self
