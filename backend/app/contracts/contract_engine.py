"""Recovery Contract processing engine: load, validate, plan, and evaluate decisions."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import jsonschema
import yaml
from pydantic import ValidationError

from app.contracts.contract_attestation import (
    CANONICALIZATION_VERSION,
    canonicalize_contract,
    compute_content_hash,
)
from app.contracts.schemas import RecoveryContractDocument
from app.planning.dependency_graph import ComponentNode, compute_recovery_order

OutcomeType = Literal["PASS", "FAIL", "UNKNOWN", "ERROR", "SKIPPED_DISABLED"]
DecisionType = Literal["ACCEPT", "REJECT", "MANUAL_REVIEW"]

DEFAULT_SCHEMA_PATH = (
    Path(__file__).resolve().parents[3] / "contracts" / "schemas" / "contract-schema-v1.yaml"
)


@dataclass(frozen=True)
class ValidationErrorItem:
    """Structured error emitted during YAML / JSON Schema / Pydantic contract validation."""

    field_path: str
    message: str
    error_type: str


@dataclass(frozen=True)
class PlannedCheck:
    """Single check scheduled in an assessment plan derived from a Recovery Contract."""

    category: str
    check_name: str
    mandatory: bool
    enabled: bool
    status_hint: str = "SCHEDULED"


@dataclass(frozen=True)
class AssessmentPlan:
    """Deterministic assessment plan generated independently of backup provider or UI."""

    application_name: str
    contract_version: str
    recovery_order: list[str]
    rto_seconds: int
    rpo_seconds: int
    checks: list[PlannedCheck]


@dataclass(frozen=True)
class ContractParseResult:
    """Outcome of loading and validating a Recovery Contract YAML payload."""

    valid: bool
    document: RecoveryContractDocument | None = None
    parsed_dict: dict[str, Any] | None = None
    content_hash: str | None = None
    canonicalization_version: str = CANONICALIZATION_VERSION
    recovery_order: list[str] = field(default_factory=list)
    assessment_plan: AssessmentPlan | None = None
    errors: list[ValidationErrorItem] = field(default_factory=list)


@dataclass(frozen=True)
class CheckObservation:
    """Observed result from a validator module fed into the acceptance policy engine."""

    category: str
    validator_name: str
    outcome: OutcomeType
    mandatory: bool = True
    failure_code: str | None = None
    explanation: str = ""
    evidence_ref: str = ""


@dataclass(frozen=True)
class DecisionOutcome:
    """Final deterministic recovery assurance decision with rule explanations."""

    decision: DecisionType
    explanation: str
    triggered_rules: list[str]
    passed_count: int
    failed_count: int
    unknown_count: int
    error_count: int
    skipped_count: int


def _load_json_schema(schema_path: Path | None = None) -> dict[str, Any] | None:
    path = schema_path or DEFAULT_SCHEMA_PATH
    if not path.is_file():
        return None
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else None


def load_and_validate_contract(
    raw_yaml: str,
    *,
    schema_path: Path | None = None,
) -> ContractParseResult:
    """Parse YAML, validate with JSON Schema + Pydantic, and build the assessment plan."""
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        return ContractParseResult(
            valid=False,
            errors=[
                ValidationErrorItem(
                    field_path="$",
                    message=f"Invalid YAML syntax: {exc}",
                    error_type="yaml_syntax_error",
                )
            ],
        )

    if not isinstance(parsed, dict):
        return ContractParseResult(
            valid=False,
            errors=[
                ValidationErrorItem(
                    field_path="$",
                    message="Recovery Contract root must be a YAML mapping/object.",
                    error_type="invalid_root_type",
                )
            ],
        )

    errors: list[ValidationErrorItem] = []

    schema = _load_json_schema(schema_path)
    if schema is not None:
        validator = jsonschema.Draft7Validator(schema)
        for err in sorted(validator.iter_errors(parsed), key=lambda e: list(e.path)):
            path_str = ".".join(str(p) for p in err.path) or "$"
            errors.append(
                ValidationErrorItem(
                    field_path=path_str,
                    message=err.message,
                    error_type="json_schema_error",
                )
            )

    try:
        doc = RecoveryContractDocument.model_validate(parsed)
    except ValidationError as exc:
        for item in exc.errors():
            loc = ".".join(str(part) for part in item.get("loc", ())) or "$"
            errors.append(
                ValidationErrorItem(
                    field_path=loc,
                    message=str(item.get("msg", "Validation error")),
                    error_type=str(item.get("type", "pydantic_error")),
                )
            )
        return ContractParseResult(valid=False, errors=errors)

    if errors:
        return ContractParseResult(valid=False, errors=errors)

    normalized = doc.model_dump(mode="json")
    content_hash = compute_content_hash(canonicalize_contract(normalized))
    order = compute_recovery_order(
        [
            ComponentNode(
                name=c.name,
                criticality=c.criticality,
                component_type=c.type,
                depends_on=tuple(c.depends_on),
            )
            for c in doc.components
        ]
    )
    plan = build_assessment_plan(doc, order)

    return ContractParseResult(
        valid=True,
        document=doc,
        parsed_dict=normalized,
        content_hash=content_hash,
        recovery_order=order,
        assessment_plan=plan,
    )


def build_assessment_plan(
    doc: RecoveryContractDocument,
    recovery_order: list[str] | None = None,
) -> AssessmentPlan:
    """Derive required validation checks from a validated Recovery Contract."""
    order = recovery_order or compute_recovery_order(
        [
            ComponentNode(
                name=c.name,
                criticality=c.criticality,
                component_type=c.type,
                depends_on=tuple(c.depends_on),
            )
            for c in doc.components
        ]
    )
    checks: list[PlannedCheck] = [
        PlannedCheck("infrastructure", "workload_readiness", mandatory=True, enabled=True),
        PlannedCheck("objectives", "rto_compliance", mandatory=True, enabled=True),
        PlannedCheck("objectives", "rpo_compliance", mandatory=True, enabled=True),
    ]

    for pvc in doc.storage.required:
        checks.append(
            PlannedCheck("storage", f"pvc:{pvc.name}", mandatory=pvc.required, enabled=True)
        )

    if doc.data_integrity.database_checks:
        checks.append(
            PlannedCheck("database", "database_integrity", mandatory=True, enabled=True)
        )
    if doc.data_integrity.repository_integrity:
        checks.append(
            PlannedCheck("database", "repository_integrity", mandatory=True, enabled=True)
        )

    for fc in doc.functional_checks:
        checks.append(
            PlannedCheck("functional", f"{fc.type}:{fc.id}", mandatory=fc.required, enabled=True)
        )

    sec = doc.security
    checks.extend(
        [
            PlannedCheck(
                "security",
                "approved_image_digest",
                mandatory=sec.approved_image_required,
                enabled=sec.approved_image_required,
                status_hint="SCHEDULED" if sec.approved_image_required else "SKIPPED_DISABLED",
            ),
            PlannedCheck(
                "security",
                "enforce_non_root",
                mandatory=sec.enforce_non_root,
                enabled=sec.enforce_non_root,
                status_hint="SCHEDULED" if sec.enforce_non_root else "SKIPPED_DISABLED",
            ),
            PlannedCheck(
                "security",
                "network_policy_presence",
                mandatory=sec.require_network_policy,
                enabled=sec.require_network_policy,
                status_hint="SCHEDULED" if sec.require_network_policy else "SKIPPED_DISABLED",
            ),
            PlannedCheck(
                "security",
                "trivy_vulnerability_scan",
                mandatory=sec.trivy_scan,
                enabled=sec.trivy_scan,
                status_hint="SCHEDULED" if sec.trivy_scan else "SKIPPED_DISABLED",
            ),
            PlannedCheck(
                "security",
                "cosign_signature_verify",
                mandatory=sec.cosign_verify,
                enabled=sec.cosign_verify,
                status_hint="SCHEDULED" if sec.cosign_verify else "SKIPPED_DISABLED",
            ),
        ]
    )

    extension_flags = [
        ("pvc_forensics", "pvc_merkle_forensics", doc.pvc_forensics.enabled),
        ("attestation", "contract_signature", doc.contract_attestation.signature_required),
        (
            "attestation",
            "anti_replay_challenge",
            doc.contract_attestation.signature_required
            and doc.contract_attestation.anti_replay.required,
        ),
        ("network_containment", "active_containment_probes", doc.network_containment.enabled),
        ("secret_lineage", "hmac_secret_and_tls_lineage", doc.secret_lineage.enabled),
        ("blast_radius", "blast_radius_graph_audit", doc.blast_radius.enabled),
    ]
    for category, name, is_enabled in extension_flags:
        checks.append(
            PlannedCheck(
                category=category,
                check_name=name,
                mandatory=is_enabled,
                enabled=is_enabled,
                status_hint="SCHEDULED" if is_enabled else "SKIPPED_DISABLED",
            )
        )

    return AssessmentPlan(
        application_name=doc.application.name,
        contract_version=doc.contract_version,
        recovery_order=order,
        rto_seconds=doc.recovery_objectives.rto_seconds,
        rpo_seconds=doc.recovery_objectives.rpo_seconds,
        checks=checks,
    )


def evaluate_acceptance_decision(
    plan: AssessmentPlan,
    observations: list[CheckObservation],
    *,
    contract_verified: bool = True,
    attestation_bound: bool = True,
) -> DecisionOutcome:
    """Evaluate deterministic ACCEPT / REJECT / MANUAL_REVIEW from validator observations.

    Rules:
      1. Missing mandatory checks or UNKNOWN/ERROR outcomes NEVER become PASS.
      2. Unverified contract signature or failed mandatory check triggers REJECT.
      3. Missing mandatory evidence, UNKNOWN, or ERROR triggers MANUAL_REVIEW (unless REJECT).
    """
    triggered_rules: list[str] = []
    passed = sum(1 for o in observations if o.outcome == "PASS")
    failed = sum(1 for o in observations if o.outcome == "FAIL")
    unknown = sum(1 for o in observations if o.outcome == "UNKNOWN")
    errored = sum(1 for o in observations if o.outcome == "ERROR")
    skipped = sum(1 for o in observations if o.outcome == "SKIPPED_DISABLED")

    if not contract_verified:
        triggered_rules.append("RULE_CONTRACT_VERIFICATION_FAILED")
        return DecisionOutcome(
            decision="REJECT",
            explanation="Recovery Contract cryptographic verification failed.",
            triggered_rules=triggered_rules,
            passed_count=passed,
            failed_count=failed,
            unknown_count=unknown,
            error_count=errored,
            skipped_count=skipped,
        )

    mandatory_failures = [o for o in observations if o.mandatory and o.outcome == "FAIL"]
    if mandatory_failures:
        for obs in mandatory_failures:
            code = obs.failure_code or f"FAIL:{obs.category}:{obs.validator_name}"
            triggered_rules.append(code)
        return DecisionOutcome(
            decision="REJECT",
            explanation=(
                f"{len(mandatory_failures)} mandatory validation check(s) failed: "
                + ", ".join(triggered_rules)
            ),
            triggered_rules=triggered_rules,
            passed_count=passed,
            failed_count=failed,
            unknown_count=unknown,
            error_count=errored,
            skipped_count=skipped,
        )

    if not attestation_bound:
        triggered_rules.append("RULE_ATTESTATION_UNBOUND")
        return DecisionOutcome(
            decision="MANUAL_REVIEW",
            explanation="Recovery evidence is missing valid anti-replay execution binding.",
            triggered_rules=triggered_rules,
            passed_count=passed,
            failed_count=failed,
            unknown_count=unknown,
            error_count=errored,
            skipped_count=skipped,
        )

    inconclusive = [o for o in observations if o.mandatory and o.outcome in ("UNKNOWN", "ERROR")]
    if inconclusive:
        for obs in inconclusive:
            code = obs.failure_code or f"{obs.outcome}:{obs.category}:{obs.validator_name}"
            triggered_rules.append(code)
        return DecisionOutcome(
            decision="MANUAL_REVIEW",
            explanation=(
                f"{len(inconclusive)} mandatory check(s) returned UNKNOWN/ERROR: "
                + ", ".join(triggered_rules)
            ),
            triggered_rules=triggered_rules,
            passed_count=passed,
            failed_count=failed,
            unknown_count=unknown,
            error_count=errored,
            skipped_count=skipped,
        )

    # Check if any mandatory scheduled checks from the plan have no PASS observation.
    observed_names = {o.validator_name for o in observations if o.outcome == "PASS"}
    missing_mandatory = [
        c.check_name
        for c in plan.checks
        if c.mandatory and c.enabled and c.check_name not in observed_names
    ]
    if missing_mandatory:
        triggered_rules.extend(f"MISSING_EVIDENCE:{name}" for name in missing_mandatory)
        return DecisionOutcome(
            decision="MANUAL_REVIEW",
            explanation=(
                "Missing mandatory validation evidence for: " + ", ".join(missing_mandatory)
            ),
            triggered_rules=triggered_rules,
            passed_count=passed,
            failed_count=failed,
            unknown_count=unknown,
            error_count=errored,
            skipped_count=skipped,
        )

    triggered_rules.append("RULE_ALL_MANDATORY_CHECKS_PASSED")
    return DecisionOutcome(
        decision="ACCEPT",
        explanation="All mandatory contract requirements and security checks passed.",
        triggered_rules=triggered_rules,
        passed_count=passed,
        failed_count=failed,
        unknown_count=unknown,
        error_count=errored,
        skipped_count=skipped,
    )
