"""Kubernetes security validators: image digests, SecurityContext, RBAC, and NetworkPolicy."""
from __future__ import annotations

import re
from typing import Any

from app.contracts.schemas import ComponentSpec, RecoveryContractDocument
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

DIGEST_RE = re.compile(r"(sha256:[a-f0-9]{64})")
DANGEROUS_CAPS = frozenset({"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"})
DANGEROUS_VERBS = frozenset({"*", "escalate", "bind", "impersonate"})
DANGEROUS_RESOURCES = frozenset(
    {
        "*",
        "secrets",
        "pods/exec",
        "pods/attach",
        "clusterroles",
        "clusterrolebindings",
        "rolebindings",
        "serviceaccounts/token",
    }
)


def _extract_digest(image_id: str | None) -> str | None:
    if not image_id:
        return None
    match = DIGEST_RE.search(image_id)
    return match.group(1) if match else None


def _match_component(image: str, components: list[ComponentSpec]) -> ComponentSpec | None:
    """Match running container image against contract component references cleanly."""
    normalized = image.split("@")[0]
    norm_repo = normalized.rsplit(":", 1)[0] if ":" in normalized.rsplit("/", 1)[-1] else normalized
    norm_tag = normalized.rsplit(":", 1)[1] if ":" in normalized.rsplit("/", 1)[-1] else None

    for comp in components:
        ref = comp.image_reference
        if not ref:
            continue
        if normalized == ref or normalized.endswith(f"/{ref}") or ref.endswith(f"/{normalized}"):
            return comp
        ref_has_tag = ":" in ref.rsplit("/", 1)[-1]
        ref_repo = ref.rsplit(":", 1)[0] if ref_has_tag else ref
        ref_tag = ref.rsplit(":", 1)[1] if ref_has_tag else None
        if norm_repo.endswith(ref_repo) and (ref_tag is None or norm_tag == ref_tag):
            return comp
    return None


def validate_approved_images(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> ValidatorFinding:
    """Verify running container images and digests match approved contract components."""
    sec = contract.security
    evidence_ref = f"k8s://{target_namespace}/pods/images"
    if not sec.approved_image_required:
        return ValidatorFinding(
            category="security",
            validator_name="approved_image_digest",
            outcome="SKIPPED_DISABLED",
            mandatory=False,
            evidence_ref=evidence_ref,
            explanation="approved_image_required is disabled in contract.",
        )

    approved_components = [c for c in contract.components if c.image_reference or c.image_digest]
    if not approved_components:
        return ValidatorFinding(
            category="security",
            validator_name="approved_image_digest",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="NO_APPROVED_IMAGES_DECLARED",
            evidence_ref=evidence_ref,
            explanation="approved_image_required is true, but no component declares an image.",
        )

    try:
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
    except K8sQueryError as exc:
        return ValidatorFinding(
            category="security",
            validator_name="approved_image_digest",
            outcome="ERROR",
            mandatory=True,
            failure_code="K8S_IMAGE_QUERY_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )

    if not pods:
        return ValidatorFinding(
            category="security",
            validator_name="approved_image_digest",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="NO_PODS_FOUND",
            evidence_ref=evidence_ref,
            explanation=f"No Pods discovered in '{target_namespace}'.",
        )

    mismatches: list[dict[str, Any]] = []
    missing_digests: list[dict[str, Any]] = []
    checked: list[dict[str, Any]] = []

    for pod in pods:
        pod_name = str((pod.get("metadata") or {}).get("name", ""))
        spec = pod.get("spec") or {}
        status = pod.get("status") or {}
        status_map = {
            str(cs.get("name", "")): cs for cs in (status.get("containerStatuses") or [])
        }
        for cont in spec.get("containers") or []:
            cname = str(cont.get("name", ""))
            image = str(cont.get("image", ""))
            cs = status_map.get(cname) or {}
            actual_digest = _extract_digest(str(cs.get("imageID", ""))) or _extract_digest(image)
            comp = _match_component(image, approved_components)
            entry = {
                "pod": pod_name,
                "container": cname,
                "image": image,
                "actual_digest": actual_digest,
                "matched_component": comp.name if comp else None,
            }
            checked.append(entry)

            if comp is None:
                # Try matching by digest if image_reference wasn't matched directly
                by_digest = [
                    c
                    for c in approved_components
                    if c.image_digest and c.image_digest == actual_digest
                ]
                if not by_digest:
                    mismatches.append({**entry, "reason": "UNAPPROVED_IMAGE"})
                    continue
                comp = by_digest[0]

            if comp.image_digest:
                if actual_digest is None:
                    missing_digests.append({**entry, "expected_digest": comp.image_digest})
                elif actual_digest != comp.image_digest:
                    mismatches.append(
                        {
                            **entry,
                            "expected_digest": comp.image_digest,
                            "reason": "IMAGE_DIGEST_MISMATCH",
                        }
                    )

    if mismatches:
        first_reason = str(mismatches[0].get("reason", "IMAGE_DIGEST_MISMATCH"))
        return ValidatorFinding(
            category="security",
            validator_name="approved_image_digest",
            outcome="FAIL",
            mandatory=True,
            failure_code=first_reason,
            evidence_ref=evidence_ref,
            explanation=f"Detected {len(mismatches)} unapproved or altered container image(s).",
            findings={"checked": checked, "mismatches": mismatches},
        )

    if missing_digests:
        return ValidatorFinding(
            category="security",
            validator_name="approved_image_digest",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="IMAGE_DIGEST_UNAVAILABLE",
            evidence_ref=evidence_ref,
            explanation="Container status lacked imageID sha256 digest required for verification.",
            findings={"checked": checked, "missing_digests": missing_digests},
        )

    return ValidatorFinding(
        category="security",
        validator_name="approved_image_digest",
        outcome="PASS",
        mandatory=True,
        evidence_ref=evidence_ref,
        explanation=f"Verified {len(checked)} running container image(s) against contract.",
        findings={"checked": checked},
    )


def validate_security_contexts(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> ValidatorFinding:
    """Validate Pod and container SecurityContexts enforce non-root & avoid privileged modes."""
    evidence_ref = f"k8s://{target_namespace}/pods/securityContext"
    if not contract.security.enforce_non_root:
        return ValidatorFinding(
            category="security",
            validator_name="enforce_non_root",
            outcome="SKIPPED_DISABLED",
            mandatory=False,
            evidence_ref=evidence_ref,
            explanation="enforce_non_root is disabled in contract.",
        )

    try:
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
    except K8sQueryError as exc:
        return ValidatorFinding(
            category="security",
            validator_name="enforce_non_root",
            outcome="ERROR",
            mandatory=True,
            failure_code="K8S_SECURITY_CONTEXT_QUERY_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )

    if not pods:
        return ValidatorFinding(
            category="security",
            validator_name="enforce_non_root",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="NO_PODS_FOUND",
            evidence_ref=evidence_ref,
            explanation=f"No Pods discovered in '{target_namespace}'.",
        )

    violations: list[dict[str, Any]] = []
    for pod in pods:
        pod_name = str((pod.get("metadata") or {}).get("name", ""))
        spec = pod.get("spec") or {}
        pod_sc = spec.get("securityContext") or {}

        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(flag) is True:
                violations.append({"pod": pod_name, "issue": f"{flag}=true"})

        for vol in spec.get("volumes") or []:
            if "hostPath" in vol:
                violations.append(
                    {"pod": pod_name, "volume": vol.get("name"), "issue": "hostPath_volume"}
                )

        all_containers = list(spec.get("containers") or []) + list(spec.get("initContainers") or [])
        for cont in all_containers:
            cname = str(cont.get("name", ""))
            csc = cont.get("securityContext") or {}
            run_as_non_root = (
                csc.get("runAsNonRoot")
                if "runAsNonRoot" in csc
                else pod_sc.get("runAsNonRoot")
            )
            run_as_user = (
                csc.get("runAsUser") if "runAsUser" in csc else pod_sc.get("runAsUser")
            )

            if run_as_user == 0:
                violations.append(
                    {"pod": pod_name, "container": cname, "issue": "runAsUser=0"}
                )
            elif run_as_non_root is not True and (run_as_user is None or int(run_as_user) <= 0):
                violations.append(
                    {
                        "pod": pod_name,
                        "container": cname,
                        "issue": "missing_runAsNonRoot_or_nonZero_runAsUser",
                    }
                )

            if csc.get("privileged") is True:
                violations.append({"pod": pod_name, "container": cname, "issue": "privileged=true"})
            if csc.get("allowPrivilegeEscalation") is True:
                violations.append(
                    {"pod": pod_name, "container": cname, "issue": "allowPrivilegeEscalation=true"}
                )
            added_caps = {
                str(c).upper() for c in ((csc.get("capabilities") or {}).get("add") or [])
            }
            dangerous = sorted(added_caps & DANGEROUS_CAPS)
            if dangerous:
                violations.append(
                    {
                        "pod": pod_name,
                        "container": cname,
                        "issue": f"dangerous_capabilities:{dangerous}",
                    }
                )

    passed = len(violations) == 0
    return ValidatorFinding(
        category="security",
        validator_name="enforce_non_root",
        outcome="PASS" if passed else "FAIL",
        mandatory=True,
        failure_code=None if passed else "ROOT_OR_UNHARDENED_CONTAINER",
        evidence_ref=evidence_ref,
        explanation=(
            f"All {len(pods)} Pod(s) enforce non-root and safe securityContext."
            if passed
            else f"Found {len(violations)} securityContext violation(s) across restored Pods."
        ),
        findings={"pods_inspected": len(pods), "violations": violations},
    )


def _rule_is_excessive(rule: dict[str, Any]) -> bool:
    verbs = {str(v).lower() for v in (rule.get("verbs") or [])}
    resources = {str(r).lower() for r in (rule.get("resources") or [])}
    api_groups = {str(g).lower() for g in (rule.get("apiGroups") or [])}

    if verbs & DANGEROUS_VERBS:
        return True
    if "*" in api_groups and "*" in resources:
        return True
    return bool(resources & DANGEROUS_RESOURCES)


def validate_rbac(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
) -> ValidatorFinding:
    """Inspect ServiceAccounts, RoleBindings, and ClusterRoleBindings for excessive permissions."""
    evidence_ref = f"k8s://{target_namespace}/rbac"
    try:
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
        roles = (recovery_client.get_json("roles", namespace=target_namespace)).get("items") or []
        role_bindings = (
            recovery_client.get_json("rolebindings", namespace=target_namespace)
        ).get("items") or []
        cluster_roles = (recovery_client.get_json("clusterroles")).get("items") or []
        cluster_role_bindings = (
            recovery_client.get_json("clusterrolebindings")
        ).get("items") or []
    except K8sQueryError as exc:
        return ValidatorFinding(
            category="security",
            validator_name="rbac_least_privilege",
            outcome="ERROR",
            mandatory=True,
            failure_code="RBAC_INSPECTION_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )

    used_sas = {
        str((p.get("spec") or {}).get("serviceAccountName") or "default") for p in pods
    }
    role_map = {str((r.get("metadata") or {}).get("name", "")): r for r in roles}
    cr_map = {str((r.get("metadata") or {}).get("name", "")): r for r in cluster_roles}

    excessive: list[dict[str, Any]] = []

    def _subject_matches(subj: dict[str, Any]) -> bool:
        kind = subj.get("kind")
        name = str(subj.get("name", ""))
        ns = subj.get("namespace")
        if kind == "ServiceAccount" and ns in (None, target_namespace):
            return not used_sas or name in used_sas
        return kind == "Group" and name == f"system:serviceaccounts:{target_namespace}"

    for rb in role_bindings:
        rb_name = str((rb.get("metadata") or {}).get("name", ""))
        subjects = rb.get("subjects") or []
        if not any(_subject_matches(s) for s in subjects):
            continue
        role_ref = rb.get("roleRef") or {}
        ref_kind = str(role_ref.get("kind", ""))
        ref_name = str(role_ref.get("name", ""))
        role_obj = role_map.get(ref_name) if ref_kind == "Role" else cr_map.get(ref_name)
        rules = (role_obj or {}).get("rules") or []
        bad_rules = [r for r in rules if _rule_is_excessive(r)]
        if ref_name in {"cluster-admin", "admin"} or bad_rules:
            excessive.append(
                {
                    "scope": "RoleBinding",
                    "binding": rb_name,
                    "role": f"{ref_kind}/{ref_name}",
                    "flagged_rules": bad_rules,
                }
            )

    for crb in cluster_role_bindings:
        crb_name = str((crb.get("metadata") or {}).get("name", ""))
        subjects = crb.get("subjects") or []
        matching_subjects = [
            s
            for s in subjects
            if (s.get("kind") == "ServiceAccount" and s.get("namespace") == target_namespace)
            or (
                s.get("kind") == "Group"
                and s.get("name") == f"system:serviceaccounts:{target_namespace}"
            )
        ]
        if not matching_subjects:
            continue
        role_ref = crb.get("roleRef") or {}
        ref_name = str(role_ref.get("name", ""))
        cr_obj = cr_map.get(ref_name) or {}
        bad_rules = [r for r in (cr_obj.get("rules") or []) if _rule_is_excessive(r)]
        if ref_name in {"cluster-admin", "admin", "edit"} or bad_rules:
            excessive.append(
                {
                    "scope": "ClusterRoleBinding",
                    "binding": crb_name,
                    "role": f"ClusterRole/{ref_name}",
                    "subjects": matching_subjects,
                    "flagged_rules": bad_rules,
                }
            )

    ok = len(excessive) == 0
    return ValidatorFinding(
        category="security",
        validator_name="rbac_least_privilege",
        outcome="PASS" if ok else "FAIL",
        mandatory=True,
        failure_code=None if ok else "EXCESSIVE_RBAC_PERMISSION",
        evidence_ref=evidence_ref,
        explanation=(
            f"No excessive RBAC permissions found for ServiceAccounts {sorted(used_sas)}."
            if ok
            else f"Detected {len(excessive)} excessive RBAC binding(s) in {target_namespace}."
        ),
        findings={"service_accounts": sorted(used_sas), "excessive_bindings": excessive},
    )


def _selector_matches_labels(
    selector: dict[str, Any], labels: dict[str, str]
) -> bool:
    match_labels = selector.get("matchLabels") or {}
    return all(labels.get(str(k)) == str(v) for k, v in match_labels.items())


def _detect_cni(recovery_client: K8sClusterClient) -> str:
    try:
        sys_pods = (recovery_client.get_json("pods", namespace="kube-system")).get("items") or []
    except K8sQueryError:
        return "unknown"
    names = " ".join(str((p.get("metadata") or {}).get("name", "")).lower() for p in sys_pods)
    for cni in ("calico", "cilium", "kindnet", "flannel", "weave"):
        if cni in names:
            return cni
    return "unknown"


def validate_network_policies(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> ValidatorFinding:
    """Verify NetworkPolicy coverage and permissive rules without assuming runtime enforcement."""
    evidence_ref = f"k8s://{target_namespace}/networkpolicies"
    if not contract.security.require_network_policy:
        return ValidatorFinding(
            category="security",
            validator_name="network_policy_presence",
            outcome="SKIPPED_DISABLED",
            mandatory=False,
            evidence_ref=evidence_ref,
            explanation="require_network_policy is disabled in contract.",
        )

    try:
        policies = (
            recovery_client.get_json(
                "networkpolicies.networking.k8s.io", namespace=target_namespace
            )
        ).get("items") or []
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
    except K8sQueryError as exc:
        return ValidatorFinding(
            category="security",
            validator_name="network_policy_presence",
            outcome="ERROR",
            mandatory=True,
            failure_code="NETWORK_POLICY_QUERY_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )

    cni = _detect_cni(recovery_client)
    if not policies:
        return ValidatorFinding(
            category="security",
            validator_name="network_policy_presence",
            outcome="FAIL",
            mandatory=True,
            failure_code="MISSING_NETWORK_POLICY",
            evidence_ref=evidence_ref,
            explanation=(
                f"No NetworkPolicy objects found in '{target_namespace}' (detected CNI: {cni})."
            ),
            findings={
                "policy_count": 0,
                "detected_cni": cni,
                "runtime_enforcement_verified": False,
            },
        )

    permissive_policies: list[str] = []
    for np in policies:
        np_name = str((np.get("metadata") or {}).get("name", ""))
        spec = np.get("spec") or {}
        if {} in (spec.get("ingress") or []) or {} in (spec.get("egress") or []):
            permissive_policies.append(np_name)

    uncovered_pods: list[str] = []
    for pod in pods:
        pod_name = str((pod.get("metadata") or {}).get("name", ""))
        raw_labels = (pod.get("metadata") or {}).get("labels") or {}
        labels = {str(k): str(v) for k, v in raw_labels.items()}
        covered = any(
            _selector_matches_labels((np.get("spec") or {}).get("podSelector") or {}, labels)
            for np in policies
        )
        if not covered:
            uncovered_pods.append(pod_name)

    findings_payload: dict[str, Any] = {
        "policy_names": [str((np.get("metadata") or {}).get("name", "")) for np in policies],
        "uncovered_pods": uncovered_pods,
        "permissive_policies": permissive_policies,
        "detected_cni": cni,
        "runtime_enforcement_verified": False,
        "note": (
            "NetworkPolicy object presence checks declaration only; active network probes "
            "(Add-On 3) are required to verify CNI runtime enforcement."
        ),
    }

    if permissive_policies:
        return ValidatorFinding(
            category="security",
            validator_name="network_policy_presence",
            outcome="FAIL",
            mandatory=True,
            failure_code="PERMISSIVE_NETWORK_POLICY",
            evidence_ref=evidence_ref,
            explanation=f"NetworkPolicy {permissive_policies} contains wildcard allow-all rules.",
            findings=findings_payload,
        )

    if uncovered_pods:
        return ValidatorFinding(
            category="security",
            validator_name="network_policy_presence",
            outcome="FAIL",
            mandatory=True,
            failure_code="UNCOVERED_POD_NETWORK_POLICY",
            evidence_ref=evidence_ref,
            explanation=f"Restored Pod(s) without covering NetworkPolicy: {uncovered_pods}.",
            findings=findings_payload,
        )

    return ValidatorFinding(
        category="security",
        validator_name="network_policy_presence",
        outcome="PASS",
        mandatory=True,
        evidence_ref=evidence_ref,
        explanation=(
            f"All {len(pods)} Pod(s) covered by {len(policies)} NetworkPolicy object(s) "
            f"(CNI={cni}; runtime enforcement not yet actively probed)."
        ),
        findings=findings_payload,
    )
