"""Infrastructure, PVC, Service availability, and safe configuration comparison validators."""
from __future__ import annotations

from typing import Any

from app.contracts.schemas import RecoveryContractDocument
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding


def _workload_summary(
    client: K8sClusterClient, namespace: str
) -> dict[str, dict[str, Any]]:
    """Collect normalized Deployment/StatefulSet/Service/ConfigMap/Secret key inventory."""
    deployments = (client.get_json("deployments", namespace=namespace)).get("items") or []
    statefulsets = (client.get_json("statefulsets", namespace=namespace)).get("items") or []
    services = (client.get_json("services", namespace=namespace)).get("items") or []
    configmaps = (client.get_json("configmaps", namespace=namespace)).get("items") or []
    secrets = (client.get_json("secrets", namespace=namespace)).get("items") or []

    def _workload_map(items: list[dict[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for item in items:
            meta = item.get("metadata") or {}
            spec = item.get("spec") or {}
            status = item.get("status") or {}
            containers = (
                ((spec.get("template") or {}).get("spec") or {}).get("containers") or []
            )
            out[str(meta.get("name", ""))] = {
                "replicas": int(spec.get("replicas") or 0),
                "ready_replicas": int(status.get("readyReplicas") or 0),
                "images": sorted(str(c.get("image", "")) for c in containers),
            }
        return out

    cm_keys = {
        str((cm.get("metadata") or {}).get("name", "")): sorted((cm.get("data") or {}).keys())
        for cm in configmaps
        if str((cm.get("metadata") or {}).get("name", "")) != "kube-root-ca.crt"
    }
    # Record ONLY key names from Secrets, NEVER Secret values (AGENTS.md Rule 9).
    secret_keys = {
        str((sec.get("metadata") or {}).get("name", "")): sorted((sec.get("data") or {}).keys())
        for sec in secrets
        if str(sec.get("type", "")) != "kubernetes.io/service-account-token"
    }
    svc_ports = {
        str((svc.get("metadata") or {}).get("name", "")): sorted(
            f"{p.get('port')}/{p.get('protocol', 'TCP')}"
            for p in ((svc.get("spec") or {}).get("ports") or [])
        )
        for svc in services
    }
    return {
        "deployments": _workload_map(deployments),
        "statefulsets": _workload_map(statefulsets),
        "services": svc_ports,
        "configmaps": cm_keys,
        "secrets": secret_keys,
    }


def validate_infrastructure_and_config(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
    source_client: K8sClusterClient | None = None,
    source_namespace: str | None = None,
) -> list[ValidatorFinding]:
    """Validate workloads, required PVCs, Service endpoints, and configuration parity."""
    results: list[ValidatorFinding] = []

    # 1. Required PVC checks aligned cleanly with plan check names `pvc:<name>`
    try:
        pvc_items = (
            recovery_client.get_json("pvc", namespace=target_namespace).get("items") or []
        )
        pvc_by_name = {
            str((item.get("metadata") or {}).get("name", "")): item for item in pvc_items
        }
        for req in contract.storage.required:
            item = pvc_by_name.get(req.name)
            if item is None:
                results.append(
                    ValidatorFinding(
                        category="storage",
                        validator_name=f"pvc:{req.name}",
                        outcome="FAIL",
                        mandatory=req.required,
                        failure_code="MISSING_REQUIRED_PVC",
                        evidence_ref=f"k8s://{target_namespace}/pvc/{req.name}",
                        explanation=f"Required PVC '{req.name}' not found in {target_namespace}.",
                        findings={"pvc_name": req.name, "present": False},
                    )
                )
                continue
            phase = str((item.get("status") or {}).get("phase", ""))
            uid = str((item.get("metadata") or {}).get("uid", ""))
            is_bound = phase == "Bound"
            results.append(
                ValidatorFinding(
                    category="storage",
                    validator_name=f"pvc:{req.name}",
                    outcome="PASS" if is_bound else "FAIL",
                    mandatory=req.required,
                    failure_code=None if is_bound else "PVC_NOT_BOUND",
                    evidence_ref=f"k8s://{target_namespace}/pvc/{req.name}",
                    explanation=(
                        f"PVC '{req.name}' is Bound (uid={uid})."
                        if is_bound
                        else f"PVC '{req.name}' is in phase '{phase}', expected Bound."
                    ),
                    findings={"pvc_name": req.name, "uid": uid, "phase": phase},
                )
            )
    except K8sQueryError as exc:
        for req in contract.storage.required:
            results.append(
                ValidatorFinding(
                    category="storage",
                    validator_name=f"pvc:{req.name}",
                    outcome="ERROR",
                    mandatory=req.required,
                    failure_code="K8S_PVC_QUERY_ERROR",
                    evidence_ref=f"k8s://{target_namespace}/pvc/{req.name}",
                    explanation=str(exc),
                    findings={"error": str(exc)},
                )
            )

    # 2. Service availability & ready endpoints + workload readiness check
    try:
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
        services = (
            recovery_client.get_json("services", namespace=target_namespace).get("items") or []
        )
        endpoints = (
            recovery_client.get_json("endpoints", namespace=target_namespace).get("items") or []
        )
        ep_by_name = {
            str((ep.get("metadata") or {}).get("name", "")): ep for ep in endpoints
        }

        pods_ready = sum(
            1
            for pod in pods
            if any(
                c.get("type") == "Ready" and c.get("status") == "True"
                for c in ((pod.get("status") or {}).get("conditions") or [])
            )
        )
        workloads_ok = len(pods) > 0 and pods_ready == len(pods)
        results.append(
            ValidatorFinding(
                category="infrastructure",
                validator_name="workload_readiness",
                outcome="PASS" if workloads_ok else "FAIL",
                mandatory=True,
                failure_code=None if workloads_ok else "WORKLOAD_NOT_READY",
                evidence_ref=f"k8s://{target_namespace}/pods",
                explanation=f"{pods_ready}/{len(pods)} Pod(s) Ready in {target_namespace}.",
                findings={"pods_ready": pods_ready, "pods_total": len(pods)},
            )
        )

        unready_services: list[str] = []
        svc_details: dict[str, int] = {}
        for svc in services:
            svc_name = str((svc.get("metadata") or {}).get("name", ""))
            spec = svc.get("spec") or {}
            if not spec.get("selector"):
                continue  # ExternalName or selectorless services do not own Pod endpoints
            ep = ep_by_name.get(svc_name) or {}
            subsets = ep.get("subsets") or []
            ready_addrs = sum(len(sub.get("addresses") or []) for sub in subsets)
            svc_details[svc_name] = ready_addrs
            if ready_addrs == 0:
                unready_services.append(svc_name)

        svc_ok = len(svc_details) > 0 and not unready_services
        results.append(
            ValidatorFinding(
                category="infrastructure",
                validator_name="service_availability",
                outcome="PASS" if svc_ok else "FAIL",
                mandatory=True,
                failure_code=None if svc_ok else "SERVICE_ENDPOINTS_UNAVAILABLE",
                evidence_ref=f"k8s://{target_namespace}/endpoints",
                explanation=(
                    f"All {len(svc_details)} selector Service(s) have active endpoints."
                    if svc_ok
                    else f"Services lacking ready endpoints: {unready_services or 'none present'}."
                ),
                findings={"service_ready_addresses": svc_details, "unready": unready_services},
            )
        )
    except K8sQueryError as exc:
        results.append(
            ValidatorFinding(
                category="infrastructure",
                validator_name="workload_readiness",
                outcome="ERROR",
                mandatory=True,
                failure_code="K8S_WORKLOAD_QUERY_ERROR",
                evidence_ref=f"k8s://{target_namespace}/pods",
                explanation=str(exc),
                findings={"error": str(exc)},
            )
        )
        results.append(
            ValidatorFinding(
                category="infrastructure",
                validator_name="service_availability",
                outcome="ERROR",
                mandatory=True,
                failure_code="K8S_SERVICE_QUERY_ERROR",
                evidence_ref=f"k8s://{target_namespace}/endpoints",
                explanation=str(exc),
                findings={"error": str(exc)},
            )
        )

    # 3. Configuration comparison (target vs source namespace manifest/keys)
    if source_client is None or not source_namespace:
        results.append(
            ValidatorFinding(
                category="config",
                validator_name="configuration_comparison",
                outcome="UNKNOWN",
                mandatory=False,
                failure_code="SOURCE_BASELINE_UNAVAILABLE",
                evidence_ref=f"k8s://{target_namespace}/config",
                explanation="Source cluster reference not supplied for configuration drift check.",
                findings={"compared": False},
            )
        )
        return results

    try:
        src_summary = _workload_summary(source_client, source_namespace)
        rec_summary = _workload_summary(recovery_client, target_namespace)
        diffs: list[dict[str, Any]] = []

        for section in ("deployments", "statefulsets", "services", "configmaps", "secrets"):
            src_map = src_summary[section]
            rec_map = rec_summary[section]
            for name, src_val in src_map.items():
                if name not in rec_map:
                    diffs.append({"section": section, "name": name, "issue": "missing_in_recovery"})
                elif rec_map[name] != src_val:
                    diffs.append(
                        {
                            "section": section,
                            "name": name,
                            "issue": "mismatch",
                            "source": src_val,
                            "recovery": rec_map[name],
                        }
                    )

        drift_free = len(diffs) == 0
        results.append(
            ValidatorFinding(
                category="config",
                validator_name="configuration_comparison",
                outcome="PASS" if drift_free else "FAIL",
                mandatory=True,
                failure_code=None if drift_free else "CONFIG_DRIFT_DETECTED",
                evidence_ref=f"k8s://{target_namespace}/config-diff/{source_namespace}",
                explanation=(
                    f"Restored configuration in {target_namespace} matches {source_namespace}."
                    if drift_free
                    else f"Detected {len(diffs)} configuration difference(s) vs {source_namespace}."
                ),
                findings={"diffs": diffs, "checked_sections": list(src_summary.keys())},
            )
        )
    except K8sQueryError as exc:
        results.append(
            ValidatorFinding(
                category="config",
                validator_name="configuration_comparison",
                outcome="UNKNOWN",
                mandatory=False,
                failure_code="CONFIG_COMPARISON_ERROR",
                evidence_ref=f"k8s://{target_namespace}/config",
                explanation=f"Unable to compare configuration with source: {exc}",
                findings={"error": str(exc)},
            )
        )

    return results
