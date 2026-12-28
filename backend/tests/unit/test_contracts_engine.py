"""Unit tests for Recovery Contract parsing, validation, planning, and decisions."""
from __future__ import annotations

from pathlib import Path

from app.contracts.contract_engine import (
    CheckObservation,
    evaluate_acceptance_decision,
    load_and_validate_contract,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_example_contracts_validate_cleanly() -> None:
    for filename in (
        "gitea-contract-v1.yaml",
        "gitea-contract-v2.yaml",
        "wordpress-contract-v1.yaml",
        "wordpress-contract-v2.yaml",
    ):
        raw = (REPO_ROOT / "contracts" / "examples" / filename).read_text(encoding="utf-8")
        result = load_and_validate_contract(raw)
        assert result.valid, f"{filename} failed validation: {result.errors}"
        assert result.document is not None
        assert result.assessment_plan is not None
        assert result.content_hash is not None
        assert result.content_hash.startswith("sha256:")


def test_gitea_contract_orders_postgres_before_gitea() -> None:
    raw = (REPO_ROOT / "contracts" / "examples" / "gitea-contract-v1.yaml").read_text(
        encoding="utf-8"
    )
    result = load_and_validate_contract(raw)
    assert result.valid
    assert result.recovery_order == ["postgres", "gitea"]


def test_disabled_extensions_marked_skipped_not_pass() -> None:
    raw = (REPO_ROOT / "contracts" / "examples" / "gitea-contract-v1.yaml").read_text(
        encoding="utf-8"
    )
    result = load_and_validate_contract(raw)
    assert result.assessment_plan is not None
    pvc_check = next(
        c for c in result.assessment_plan.checks if c.check_name == "pvc_merkle_forensics"
    )
    assert pvc_check.enabled is False
    assert pvc_check.status_hint == "SKIPPED_DISABLED"


def test_invalid_yaml_returns_structured_error() -> None:
    result = load_and_validate_contract("contract_version: [unclosed")
    assert not result.valid
    assert result.errors[0].error_type == "yaml_syntax_error"


def test_typo_in_security_field_is_rejected() -> None:
    bad_yaml = """
contract_version: "1.0"
application:
  name: "app"
  criticality: "high"
recovery_objectives:
  rto_seconds: 600
  rpo_seconds: 60
components:
  - name: "api"
    type: "application"
    criticality: "high"
security:
  enforce_nonroot: true
"""
    result = load_and_validate_contract(bad_yaml)
    assert not result.valid
    assert any("enforce_nonroot" in e.field_path for e in result.errors)


def test_zero_rto_produces_useful_error() -> None:
    bad_yaml = """
contract_version: "1.0"
application:
  name: "broken-app"
  criticality: "critical"
recovery_objectives:
  rto_seconds: 0
  rpo_seconds: 60
components:
  - name: "a"
    type: "application"
    criticality: "high"
"""
    result = load_and_validate_contract(bad_yaml)
    assert not result.valid
    messages = " | ".join(f"{e.field_path}: {e.message}" for e in result.errors)
    assert "rto_seconds" in messages


def test_cycle_in_contract_produces_useful_error() -> None:
    bad_yaml = """
contract_version: "1.0"
application:
  name: "cyclic-app"
  criticality: "critical"
recovery_objectives:
  rto_seconds: 600
  rpo_seconds: 60
components:
  - name: "a"
    type: "application"
    criticality: "high"
    depends_on: ["b"]
  - name: "b"
    type: "application"
    criticality: "high"
    depends_on: ["a"]
"""
    result = load_and_validate_contract(bad_yaml)
    assert not result.valid
    messages = " | ".join(f"{e.field_path}: {e.message}" for e in result.errors)
    assert "cycle" in messages.lower()


def test_acceptance_engine_decisions() -> None:
    raw = (REPO_ROOT / "contracts" / "examples" / "gitea-contract-v1.yaml").read_text(
        encoding="utf-8"
    )
    parsed = load_and_validate_contract(raw)
    assert parsed.assessment_plan is not None
    plan = parsed.assessment_plan

    all_pass = [
        CheckObservation(
            category=c.category,
            validator_name=c.check_name,
            outcome="PASS" if c.enabled else "SKIPPED_DISABLED",
            mandatory=c.mandatory,
            evidence_ref=f"ev://{c.check_name}",
        )
        for c in plan.checks
    ]
    assert evaluate_acceptance_decision(plan, all_pass).decision == "ACCEPT"

    # Mandatory failure overrides everything -> REJECT
    with_fail = list(all_pass)
    with_fail[0] = CheckObservation(
        category="infrastructure",
        validator_name="workload_readiness",
        outcome="FAIL",
        mandatory=True,
        failure_code="POD_NOT_READY",
    )
    fail_decision = evaluate_acceptance_decision(plan, with_fail)
    assert fail_decision.decision == "REJECT"
    assert "POD_NOT_READY" in fail_decision.triggered_rules

    # UNKNOWN mandatory check -> MANUAL_REVIEW (never PASS/ACCEPT)
    with_unknown = list(all_pass)
    with_unknown[0] = CheckObservation(
        category="infrastructure",
        validator_name="workload_readiness",
        outcome="UNKNOWN",
        mandatory=True,
        failure_code="CLUSTER_UNREACHABLE",
    )
    assert evaluate_acceptance_decision(plan, with_unknown).decision == "MANUAL_REVIEW"

    # Missing mandatory evidence -> MANUAL_REVIEW
    missing = [o for o in all_pass if o.validator_name != "rto_compliance"]
    missing_decision = evaluate_acceptance_decision(plan, missing)
    assert missing_decision.decision == "MANUAL_REVIEW"
    assert "MISSING_EVIDENCE:rto_compliance" in missing_decision.triggered_rules

    # Unverified contract signature -> REJECT
    assert (
        evaluate_acceptance_decision(plan, all_pass, contract_verified=False).decision
        == "REJECT"
    )
