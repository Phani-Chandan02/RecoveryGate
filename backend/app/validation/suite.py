"""Validation suite orchestrator executing Prompt 5 checks and the Acceptance Engine."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.contracts.contract_attestation import PublicKeyRegistry
from app.contracts.contract_engine import (
    AssessmentPlan,
    DecisionOutcome,
    evaluate_acceptance_decision,
)
from app.contracts.schemas import RecoveryContractDocument
from app.models.security import PvcBaseline, SecretFingerprint
from app.planning.blast_radius import validate_blast_radius_snapshot
from app.security.containment_prober import (
    ContainmentProbeRunner,
    validate_network_containment,
)
from app.security.cosign_verifier import CosignRunner, verify_images_with_cosign
from app.security.k8s_security_validator import (
    validate_approved_images,
    validate_network_policies,
    validate_rbac,
    validate_security_contexts,
)
from app.security.pvc_forensics import PvcInspectorFn, validate_pvc_forensics
from app.security.secret_lineage import KmsVerifierFn, validate_secret_lineage
from app.security.trivy_scanner import TrivyRunner, scan_images_with_trivy
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding
from app.validation.database_validator import validate_database_integrity
from app.validation.gitea_validator import GitRunner, validate_gitea_and_functional_workflows
from app.validation.infrastructure_validator import validate_infrastructure_and_config
from app.validation.wordpress_validator import validate_wordpress_and_functional_workflows


@dataclass(frozen=True)
class ValidationSuiteOutput:
    """Complete validator outputs plus deterministic acceptance decision."""

    findings: list[ValidatorFinding]
    decision_outcome: DecisionOutcome
    recovery_order: list[str]
    pvc_scan_duration_seconds: int | None = None
    network_probe_duration_seconds: int | None = None


def _collect_live_image_refs(
    findings: list[ValidatorFinding],
    recovery_client: K8sClusterClient,
    target_namespace: str,
) -> tuple[list[str], list[str]]:
    """Return (image_tags, digest_or_tag_refs) observed in running Pods."""
    for f in findings:
        if f.validator_name == "approved_image_digest" and f.findings.get("checked"):
            checked: list[dict[str, Any]] = f.findings["checked"]
            images = [str(e.get("image", "")) for e in checked if e.get("image")]
            digest_refs = []
            for e in checked:
                img = str(e.get("image", ""))
                dig = e.get("actual_digest")
                if img and dig:
                    digest_refs.append(f"{img.split('@')[0]}@{dig}")
                elif img:
                    digest_refs.append(img)
            return images, digest_refs

    try:
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
    except K8sQueryError:
        return [], []
    images = []
    digest_refs = []
    for pod in pods:
        status_map = {
            str(cs.get("name", "")): cs
            for cs in ((pod.get("status") or {}).get("containerStatuses") or [])
        }
        for cont in (pod.get("spec") or {}).get("containers") or []:
            cname = str(cont.get("name", ""))
            img = str(cont.get("image", ""))
            if img:
                images.append(img)
                cs = status_map.get(cname) or {}
                image_id = str(cs.get("imageID", ""))
                if "@sha256:" in image_id:
                    digest_refs.append(f"{img.split('@')[0]}@{image_id.split('@', 1)[1]}")
                else:
                    digest_refs.append(img)
    return images, digest_refs


def _evaluate_objectives(
    plan: AssessmentPlan,
    *,
    elapsed_rto_seconds: int,
    rpo_seconds: int,
    namespace: str,
) -> list[ValidatorFinding]:
    rto_ok = elapsed_rto_seconds <= plan.rto_seconds
    rpo_ok = rpo_seconds <= plan.rpo_seconds
    return [
        ValidatorFinding(
            category="objectives",
            validator_name="rto_compliance",
            outcome="PASS" if rto_ok else "FAIL",
            mandatory=True,
            failure_code=None if rto_ok else "RTO_EXCEEDED",
            evidence_ref=f"metrics://{namespace}/rto",
            explanation=(
                f"Measured RTO {elapsed_rto_seconds}s is within target {plan.rto_seconds}s."
                if rto_ok
                else f"Measured RTO {elapsed_rto_seconds}s exceeded target {plan.rto_seconds}s."
            ),
            findings={"actual_seconds": elapsed_rto_seconds, "target_seconds": plan.rto_seconds},
        ),
        ValidatorFinding(
            category="objectives",
            validator_name="rpo_compliance",
            outcome="PASS" if rpo_ok else "FAIL",
            mandatory=True,
            failure_code=None if rpo_ok else "RPO_EXCEEDED",
            evidence_ref=f"metrics://{namespace}/rpo",
            explanation=(
                f"Backup age RPO {rpo_seconds}s is within target {plan.rpo_seconds}s."
                if rpo_ok
                else f"Backup age RPO {rpo_seconds}s exceeded target {plan.rpo_seconds}s."
            ),
            findings={"actual_seconds": rpo_seconds, "target_seconds": plan.rpo_seconds},
        ),
    ]


def run_drill_validation_suite(
    *,
    contract_doc: RecoveryContractDocument,
    assessment_plan: AssessmentPlan,
    target_namespace: str,
    source_namespace: str,
    elapsed_rto_seconds: int,
    rpo_seconds: int,
    recovery_client: K8sClusterClient,
    source_client: K8sClusterClient | None = None,
    contract_verified: bool = True,
    attestation_bound: bool = True,
    existing_observations: list[ValidatorFinding] | None = None,
    trivy_runner: TrivyRunner | None = None,
    cosign_runner: CosignRunner | None = None,
    cosign_public_key_path: str | None = None,
    git_runner: GitRunner | None = None,
    gitea_base_url_override: str | None = None,
    application_id: str | None = None,
    pvc_baselines: list[PvcBaseline] | None = None,
    baseline_key_registry: PublicKeyRegistry | None = None,
    pvc_inspector: PvcInspectorFn | None = None,
    secret_fingerprints: list[SecretFingerprint] | None = None,
    hmac_key_material: tuple[bytes, str] | None = None,
    kms_verifier: KmsVerifierFn | None = None,
    containment_probe_runner: ContainmentProbeRunner | None = None,
) -> ValidationSuiteOutput:
    """Execute full application + security validation suite and evaluate decision."""
    findings: list[ValidatorFinding] = []

    findings.extend(
        _evaluate_objectives(
            assessment_plan,
            elapsed_rto_seconds=elapsed_rto_seconds,
            rpo_seconds=rpo_seconds,
            namespace=target_namespace,
        )
    )
    findings.extend(
        validate_infrastructure_and_config(
            recovery_client,
            target_namespace=target_namespace,
            contract=contract_doc,
            source_client=source_client,
            source_namespace=source_namespace,
        )
    )
    findings.extend(
        validate_database_integrity(
            recovery_client,
            target_namespace=target_namespace,
            contract=contract_doc,
        )
    )
    comp_hints = " ".join(
        f"{c.name} {c.image_reference or ''}".lower() for c in contract_doc.components
    )
    uses_git_checks = contract_doc.data_integrity.repository_integrity or any(
        fc.type in ("repository_validation", "git_operation")
        for fc in contract_doc.functional_checks
    )
    if ("wordpress" in comp_hints or "mariadb" in comp_hints) and not uses_git_checks:
        findings.extend(
            validate_wordpress_and_functional_workflows(
                recovery_client,
                target_namespace=target_namespace,
                contract=contract_doc,
                base_url_override=gitea_base_url_override,
            )
        )
    else:
        findings.extend(
            validate_gitea_and_functional_workflows(
                recovery_client,
                target_namespace=target_namespace,
                contract=contract_doc,
                base_url_override=gitea_base_url_override,
                git_runner=git_runner,
            )
        )

    findings.append(
        validate_approved_images(
            recovery_client,
            target_namespace=target_namespace,
            contract=contract_doc,
        )
    )
    findings.append(
        validate_security_contexts(
            recovery_client,
            target_namespace=target_namespace,
            contract=contract_doc,
        )
    )
    findings.append(validate_rbac(recovery_client, target_namespace=target_namespace))
    findings.append(
        validate_network_policies(
            recovery_client,
            target_namespace=target_namespace,
            contract=contract_doc,
        )
    )

    images, digest_refs = _collect_live_image_refs(
        findings, recovery_client, target_namespace
    )
    findings.append(
        scan_images_with_trivy(
            images,
            enabled=contract_doc.security.trivy_scan,
            max_allowed_critical_cves=contract_doc.security.max_allowed_critical_cves,
            runner=trivy_runner,
        )
    )
    findings.append(
        verify_images_with_cosign(
            digest_refs,
            enabled=contract_doc.security.cosign_verify,
            public_key_path=cosign_public_key_path,
            runner=cosign_runner,
        )
    )
    pvc_finding, pvc_seconds = validate_pvc_forensics(
        recovery_client,
        application_id=application_id or contract_doc.application.name,
        target_namespace=target_namespace,
        source_namespace=source_namespace,
        contract=contract_doc,
        baselines=pvc_baselines,
        key_registry=baseline_key_registry,
        inspector=pvc_inspector,
    )
    findings.append(pvc_finding)
    findings.append(
        validate_secret_lineage(
            recovery_client,
            target_namespace=target_namespace,
            source_namespace=source_namespace,
            contract=contract_doc,
            source_client=source_client,
            baseline_fingerprints=secret_fingerprints,
            hmac_key_material=hmac_key_material,
            kms_verifier=kms_verifier,
        )
    )
    net_finding, net_seconds = validate_network_containment(
        recovery_client,
        target_namespace=target_namespace,
        source_namespace=source_namespace,
        contract=contract_doc,
        probe_runner=containment_probe_runner,
    )
    findings.append(net_finding)
    findings.append(
        validate_blast_radius_snapshot(
            recovery_client,
            target_namespace=target_namespace,
            contract=contract_doc,
        )
    )

    all_observations = [f.to_observation() for f in (existing_observations or [])]
    all_observations.extend(f.to_observation() for f in findings)

    decision_outcome = evaluate_acceptance_decision(
        assessment_plan,
        all_observations,
        contract_verified=contract_verified,
        attestation_bound=attestation_bound,
    )
    return ValidationSuiteOutput(
        findings=findings,
        decision_outcome=decision_outcome,
        recovery_order=assessment_plan.recovery_order,
        pvc_scan_duration_seconds=(
            int(round(pvc_seconds)) if contract_doc.pvc_forensics.enabled else None
        ),
        network_probe_duration_seconds=(
            int(round(net_seconds)) if contract_doc.network_containment.enabled else None
        ),
    )
