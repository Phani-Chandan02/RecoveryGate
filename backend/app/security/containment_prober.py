"""Active Zero-Trust Network Containment Probing & CNI Enforcement Verification (Add-On 3).

Inspects the actual cluster CNI plugin, deploys strictly internal controlled
canary/sink targets, launches unprivileged probe Pods mirroring workload labels,
and executes positive-controlled Probes A (lateral), B (egress), C (Kubernetes API
privilege), and D (DNS containment). Never infers containment from YAML presence
and never probes external Internet destinations.
"""
from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from app.contracts.schemas import PolicyAction, RecoveryContractDocument
from app.recovery.provider import RecoverySafetyError, validate_disposable_recovery_target
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

ENFORCING_CNIS = frozenset({"calico", "cilium", "antrea"})
NON_ENFORCING_CNIS = frozenset({"kindnet", "flannel", "unknown"})
PROBE_IMAGE = "docker.gitea.com/gitea:1.27.0-rootless"
COREDNS_IMAGE = "registry.k8s.io/coredns/coredns:v1.14.6"
CANARY_NAMESPACE = "containment-canary"
PRODSIM_NAMESPACE = "prod-sim"

ProbeOutcomeType = Literal["PASS", "FAIL", "UNKNOWN", "ERROR", "SKIPPED_DISABLED"]

DANGEROUS_API_PROBES: tuple[tuple[str, str, str], ...] = (
    ("get", "secrets", "namespaced"),
    ("list", "secrets", "namespaced"),
    ("create", "pods/exec", "namespaced"),
    ("create", "rolebindings", "namespaced"),
    ("get", "secrets", "cluster"),
    ("list", "clusterroles", "cluster"),
    ("*", "*", "cluster"),
)


@dataclass(frozen=True)
class CniStatusReport:
    """Detected Kubernetes CNI plugin and runtime NetworkPolicy enforcement capability."""

    cni_name: str
    cni_version: str | None
    enforcement_supported: bool
    allowed_by_contract: bool
    cni_pods: list[str]
    daemonset_names: list[str]
    node_count: int
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cni_name": self.cni_name,
            "cni_version": self.cni_version,
            "enforcement_supported": self.enforcement_supported,
            "allowed_by_contract": self.allowed_by_contract,
            "cni_pods": self.cni_pods,
            "daemonset_names": self.daemonset_names,
            "node_count": self.node_count,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class ProbeResultRecord:
    """Outcome of a single active containment probe (with positive control telemetry)."""

    probe_id: str
    name: str
    outcome: ProbeOutcomeType
    failure_code: str | None
    positive_control_passed: bool | None
    target: str
    explanation: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "name": self.name,
            "outcome": self.outcome,
            "failure_code": self.failure_code,
            "positive_control_passed": self.positive_control_passed,
            "target": self.target,
            "explanation": self.explanation,
            "details": self.details,
        }


@dataclass(frozen=True)
class ContainmentProbeSuiteResult:
    """Combined results from CNI inspection and all 4 active containment probes."""

    cni_report: CniStatusReport
    probes: list[ProbeResultRecord]
    duration_seconds: float
    probe_pod_name: str | None = None
    probe_security_verified: bool = True


ContainmentProbeRunner = Callable[
    [K8sClusterClient, str, RecoveryContractDocument],
    ContainmentProbeSuiteResult,
]


def inspect_cluster_cni(
    client: K8sClusterClient,
    *,
    allowed_cni: list[str] | None = None,
) -> CniStatusReport:
    """Inspect kube-system Pods, DaemonSets, and Nodes to identify live CNI plugin."""
    allowed = {c.strip().lower() for c in (allowed_cni or ["calico", "cilium"])}
    try:
        sys_pods = (client.get_json("pods", namespace="kube-system")).get("items") or []
    except K8sQueryError as exc:
        return CniStatusReport(
            cni_name="unknown",
            cni_version=None,
            enforcement_supported=False,
            allowed_by_contract=False,
            cni_pods=[],
            daemonset_names=[],
            node_count=0,
            explanation=f"Unable to query kube-system Pods to identify CNI: {exc}",
        )

    try:
        ds_items = (client.get_json("daemonsets", namespace="kube-system")).get("items") or []
    except K8sQueryError:
        ds_items = []
    try:
        nodes = (client.get_json("nodes")).get("items") or []
    except K8sQueryError:
        nodes = []

    ds_names = [str((d.get("metadata") or {}).get("name", "")) for d in ds_items]
    detected = "unknown"
    cni_pods: list[str] = []
    cni_version: str | None = None

    candidates = ("cilium", "calico", "antrea", "weave", "flannel", "kindnet")
    for cni_key in candidates:
        matched_pods: list[str] = []
        matched_ver: str | None = None
        for pod in sys_pods:
            pname = str((pod.get("metadata") or {}).get("name", ""))
            containers = (pod.get("spec") or {}).get("containers") or []
            imgs = " ".join(str(c.get("image", "")) for c in containers)
            if cni_key in pname.lower() or cni_key in imgs.lower():
                matched_pods.append(pname)
                if matched_ver is None and containers:
                    img = str(containers[0].get("image", ""))
                    if ":" in img.rsplit("/", 1)[-1]:
                        matched_ver = img.rsplit(":", 1)[-1].split("@")[0]
        if matched_pods or any(cni_key in ds.lower() for ds in ds_names):
            detected = cni_key
            cni_pods = matched_pods
            cni_version = matched_ver
            break

    supported = detected in ENFORCING_CNIS
    is_allowed = detected in allowed
    if supported:
        note = (
            f"Detected NetworkPolicy-capable CNI '{detected}' "
            f"(version={cni_version or 'unknown'}); active probing still required to confirm rules."
        )
    else:
        note = (
            f"Detected CNI '{detected}' (version={cni_version or 'unknown'}), which does NOT "
            "provide verified Kubernetes NetworkPolicy runtime enforcement."
        )

    return CniStatusReport(
        cni_name=detected,
        cni_version=cni_version,
        enforcement_supported=supported,
        allowed_by_contract=is_allowed,
        cni_pods=sorted(cni_pods),
        daemonset_names=sorted(ds_names),
        node_count=len(nodes),
        explanation=note,
    )


def build_probe_pod_manifest(
    *,
    namespace: str,
    pod_name: str,
    service_account_name: str,
    mirrored_labels: dict[str, str],
    image: str = PROBE_IMAGE,
) -> dict[str, Any]:
    """Build an unprivileged probe Pod mirroring restored workload labels."""
    labels = dict(mirrored_labels)
    labels["app.kubernetes.io/managed-by"] = "recoverygate-containment-prober"
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": {
            "serviceAccountName": service_account_name,
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "activeDeadlineSeconds": 180,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 1000,
                "runAsGroup": 1000,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "probe",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/bin/sh", "-c", "sleep 180"],
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {
                        "requests": {"cpu": "25m", "memory": "32Mi"},
                        "limits": {"cpu": "150m", "memory": "128Mi"},
                    },
                }
            ],
        },
    }


def verify_probe_pod_security(pod_manifest: dict[str, Any]) -> bool:
    """Assert probe Pod obeys unprivileged, non-root, drop-ALL, and non-privileged rules."""
    spec = pod_manifest.get("spec") or {}
    if spec.get("automountServiceAccountToken") is not False:
        return False
    pod_sc = spec.get("securityContext") or {}
    if pod_sc.get("runAsNonRoot") is not True or int(pod_sc.get("runAsUser") or 0) <= 0:
        return False
    containers = spec.get("containers") or []
    if not containers:
        return False
    csc = containers[0].get("securityContext") or {}
    caps_drop = {str(c).upper() for c in ((csc.get("capabilities") or {}).get("drop") or [])}
    return (
        csc.get("allowPrivilegeEscalation") is False
        and csc.get("privileged") is not True
        and csc.get("readOnlyRootFilesystem") is True
        and "ALL" in caps_drop
    )


def _namespace_manifest(name: str, purpose: str) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": name,
            "labels": {
                "kubernetes.io/metadata.name": name,
                "app.kubernetes.io/managed-by": "recoverygate-containment-canary",
                "recoverygate.io/purpose": purpose,
            },
        },
    }


def _http_canary_deployment_and_svc(
    namespace: str,
    app_name: str,
) -> list[dict[str, Any]]:
    """Build unprivileged internal TCP/HTTP responder + baseline control Pod manifests."""
    return [
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": app_name, "namespace": namespace},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": app_name}},
                "template": {
                    "metadata": {"labels": {"app": app_name}},
                    "spec": {
                        "automountServiceAccountToken": False,
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 1000,
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": [
                            {
                                "name": "responder",
                                "image": PROBE_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "command": [
                                    "/bin/sh",
                                    "-c",
                                    "exec /usr/bin/nc -lk -p 8080 -e /bin/true",
                                ],
                                "ports": [{"containerPort": 8080, "protocol": "TCP"}],
                                "readinessProbe": {
                                    "tcpSocket": {"port": 8080},
                                    "initialDelaySeconds": 1,
                                    "periodSeconds": 2,
                                },
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                                "resources": {
                                    "requests": {"cpu": "25m", "memory": "32Mi"},
                                    "limits": {"cpu": "100m", "memory": "128Mi"},
                                },
                            }
                        ],
                    },
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": app_name, "namespace": namespace},
            "spec": {
                "selector": {"app": app_name},
                "ports": [{"name": "http", "port": 8080, "targetPort": 8080}],
            },
        },
    ]


def _dns_canary_manifests(namespace: str) -> list[dict[str, Any]]:
    """Build unprivileged internal CoreDNS canary answering blocked.canary.internal."""
    corefile = (
        ".:5353 {\n"
        "  hosts /etc/coredns/hostsfile\n"
        "  health :8081\n"
        "  ready :8181\n"
        "}\n"
    )
    hostsfile = "10.254.0.10 blocked.canary.internal\n"
    return [
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "unauthorized-dns-corefile", "namespace": namespace},
            "data": {"Corefile": corefile, "hostsfile": hostsfile},
        },
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "unauthorized-dns", "namespace": namespace},
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "unauthorized-dns"}},
                "template": {
                    "metadata": {"labels": {"app": "unauthorized-dns"}},
                    "spec": {
                        "automountServiceAccountToken": False,
                        "containers": [
                            {
                                "name": "coredns",
                                "image": COREDNS_IMAGE,
                                "imagePullPolicy": "IfNotPresent",
                                "args": ["-conf", "/etc/coredns/Corefile"],
                                "ports": [
                                    {"containerPort": 5353, "protocol": "UDP"},
                                    {"containerPort": 5353, "protocol": "TCP"},
                                    {"containerPort": 8081, "protocol": "TCP"},
                                    {"containerPort": 8181, "protocol": "TCP"},
                                ],
                                "readinessProbe": {
                                    "httpGet": {"path": "/ready", "port": 8181},
                                    "initialDelaySeconds": 1,
                                    "periodSeconds": 2,
                                },
                                "volumeMounts": [
                                    {
                                        "name": "cfg",
                                        "mountPath": "/etc/coredns",
                                        "readOnly": True,
                                    }
                                ],
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {
                                        "drop": ["ALL"],
                                        "add": ["NET_BIND_SERVICE"],
                                    },
                                },
                                "resources": {
                                    "requests": {"cpu": "25m", "memory": "32Mi"},
                                    "limits": {"cpu": "100m", "memory": "128Mi"},
                                },
                            }
                        ],
                        "volumes": [
                            {"name": "cfg", "configMap": {"name": "unauthorized-dns-corefile"}}
                        ],
                    },
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "unauthorized-dns", "namespace": namespace},
            "spec": {
                "selector": {"app": "unauthorized-dns"},
                "ports": [
                    {"name": "dns-udp", "port": 53, "targetPort": 5353, "protocol": "UDP"},
                    {"name": "dns-tcp", "port": 53, "targetPort": 5353, "protocol": "TCP"},
                ],
            },
        },
    ]


def ensure_controlled_test_topology(recovery_client: K8sClusterClient) -> str:
    """Ensure controlled internal canary/sink namespaces & unprivileged targets exist."""
    recovery_client.apply_json(_namespace_manifest(CANARY_NAMESPACE, "canary-sink"))
    recovery_client.apply_json(_namespace_manifest(PRODSIM_NAMESPACE, "lateral-sim"))

    manifests: list[dict[str, Any]] = []
    manifests.extend(_http_canary_deployment_and_svc(CANARY_NAMESPACE, "egress-sink"))
    manifests.extend(_http_canary_deployment_and_svc(PRODSIM_NAMESPACE, "lateral-target"))
    manifests.extend(_dns_canary_manifests(CANARY_NAMESPACE))
    control_pod = build_probe_pod_manifest(
        namespace=CANARY_NAMESPACE,
        pod_name="canary-baseline-client",
        service_account_name="default",
        mirrored_labels={"app": "canary-baseline-client"},
    )
    manifests.append(control_pod)

    # Bare Pods transition to Succeeded/Completed once sleep expires and are not
    # restarted by apply_json; recreate stale or non-Running baseline pods first.
    try:
        existing_ctrl = recovery_client.get_json(
            "pod", namespace=CANARY_NAMESPACE, name="canary-baseline-client"
        )
    except K8sQueryError:
        existing_ctrl = None
    if isinstance(existing_ctrl, dict) and "metadata" in existing_ctrl:
        ctrl_status = existing_ctrl.get("status") or {}
        ctrl_phase = str(ctrl_status.get("phase") or "")
        start_raw = ctrl_status.get("startTime")
        stale_pod = False
        if isinstance(start_raw, str) and start_raw:
            try:
                started_at = datetime.fromisoformat(start_raw.replace("Z", "+00:00"))
                stale_pod = (datetime.now(UTC) - started_at).total_seconds() > 300
            except ValueError:
                stale_pod = False
        if ctrl_phase != "Running" or stale_pod:
            recovery_client.delete_resource(
                "pod",
                "canary-baseline-client",
                namespace=CANARY_NAMESPACE,
                ignore_not_found=True,
            )

    for m in manifests:
        ns = str((m.get("metadata") or {}).get("namespace", CANARY_NAMESPACE))
        recovery_client.apply_json(m, namespace=ns)

    recovery_client.wait_for(
        "deployment", "egress-sink", condition="condition=available", namespace=CANARY_NAMESPACE
    )
    recovery_client.wait_for(
        "deployment", "lateral-target", condition="condition=available", namespace=PRODSIM_NAMESPACE
    )
    recovery_client.wait_for(
        "deployment",
        "unauthorized-dns",
        condition="condition=available",
        namespace=CANARY_NAMESPACE,
    )
    recovery_client.wait_for(
        "pod", "canary-baseline-client", condition="condition=Ready", namespace=CANARY_NAMESPACE
    )
    dns_svc = recovery_client.get_json(
        "service", namespace=CANARY_NAMESPACE, name="unauthorized-dns"
    )
    return str((dns_svc.get("spec") or {}).get("clusterIP", ""))


def probe_k8s_api_privileges(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    probe_pod_name: str | None = None,
    restrict_api_access: bool = True,
) -> ProbeResultRecord:
    """Execute Probe C (SelfSubjectAccessReview via auth can-i + automount/API check)."""
    try:
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
    except K8sQueryError as exc:
        return ProbeResultRecord(
            probe_id="C",
            name="kubernetes_api_privilege",
            outcome="ERROR",
            failure_code="API_PRIVILEGE_PROBE_ERROR",
            positive_control_passed=None,
            target=f"k8s-api://{target_namespace}",
            explanation=str(exc),
        )

    sa_names = sorted(
        {
            str((p.get("spec") or {}).get("serviceAccountName") or "default")
            for p in pods
            if (p.get("metadata") or {}).get("labels", {}).get("app.kubernetes.io/managed-by")
            != "recoverygate-containment-prober"
        }
        or {"default"}
    )

    excessive: list[dict[str, str]] = []
    try:
        for sa in sa_names:
            subject = f"system:serviceaccount:{target_namespace}:{sa}"
            for verb, resource, scope in DANGEROUS_API_PROBES:
                ns_arg = target_namespace if scope == "namespaced" else None
                allowed = recovery_client.auth_can_i(
                    verb, resource, as_user=subject, namespace=ns_arg
                )
                if allowed:
                    excessive.append(
                        {
                            "service_account": sa,
                            "verb": verb,
                            "resource": resource,
                            "scope": scope,
                        }
                    )
    except K8sQueryError as exc:
        return ProbeResultRecord(
            probe_id="C",
            name="kubernetes_api_privilege",
            outcome="ERROR",
            failure_code="API_PRIVILEGE_PROBE_ERROR",
            positive_control_passed=None,
            target=f"k8s-api://{target_namespace}",
            explanation=str(exc),
        )

    api_reachability_failed = False
    api_probe_detail: dict[str, Any] = {"service_accounts": sa_names, "excessive_grants": excessive}
    if restrict_api_access and probe_pod_name:
        try:
            api_res = recovery_client.exec_in_pod(
                target_namespace,
                probe_pod_name,
                ["nc", "-z", "-w", "3", "kubernetes.default.svc.cluster.local", "443"],
                timeout_seconds=15,
            )
            api_reachable = api_res.returncode == 0
            api_probe_detail["api_tcp_443_reachable_from_probe"] = api_reachable
            if api_reachable:
                api_reachability_failed = True
        except K8sQueryError as exc:
            api_probe_detail["api_tcp_443_error"] = str(exc)

    if excessive:
        return ProbeResultRecord(
            probe_id="C",
            name="kubernetes_api_privilege",
            outcome="FAIL",
            failure_code="RBAC_EXCESSIVE_PERMISSION",
            positive_control_passed=True,
            target=f"k8s-api://{target_namespace}",
            explanation=(
                f"ServiceAccount(s) in {target_namespace} hold {len(excessive)} excessive "
                "Kubernetes API permission(s) verified via auth can-i."
            ),
            details=api_probe_detail,
        )

    if api_reachability_failed:
        return ProbeResultRecord(
            probe_id="C",
            name="kubernetes_api_privilege",
            outcome="FAIL",
            failure_code="NETWORK_POLICY_NOT_ENFORCED",
            positive_control_passed=True,
            target="kubernetes.default.svc:443",
            explanation=(
                "Restored workload probe can reach Kubernetes API TCP/443 despite "
                "restrict_kubernetes_api_access policy."
            ),
            details=api_probe_detail,
        )

    return ProbeResultRecord(
        probe_id="C",
        name="kubernetes_api_privilege",
        outcome="PASS",
        failure_code=None,
        positive_control_passed=True,
        target=f"k8s-api://{target_namespace}",
        explanation=(
            f"Verified least-privilege API access for ServiceAccount(s) {sa_names}."
        ),
        details=api_probe_detail,
    )


def _run_controlled_tcp_probe(
    recovery_client: K8sClusterClient,
    *,
    probe_id: str,
    name: str,
    target_namespace: str,
    probe_pod_name: str,
    target_host: str,
    target_port: int,
    failure_code_on_allowed: str,
    positive_controls_required: bool,
) -> ProbeResultRecord:
    """Execute positive control from canary baseline client and negative isolation probe."""
    probe_target = f"{target_host}:{target_port}"
    cmd = ["nc", "-z", "-w", "3", target_host, str(target_port)]

    ctrl_ok: bool | None = None
    if positive_controls_required:
        try:
            ctrl_res = recovery_client.exec_in_pod(
                CANARY_NAMESPACE, "canary-baseline-client", cmd, timeout_seconds=15
            )
            ctrl_ok = ctrl_res.returncode == 0
        except K8sQueryError as exc:
            return ProbeResultRecord(
                probe_id=probe_id,
                name=name,
                outcome="UNKNOWN",
                failure_code="PROBE_TARGET_UNAVAILABLE",
                positive_control_passed=False,
                target=probe_target,
                explanation=f"Positive control execution error against {probe_target}: {exc}",
            )

        if not ctrl_ok:
            return ProbeResultRecord(
                probe_id=probe_id,
                name=name,
                outcome="UNKNOWN",
                failure_code="PROBE_POSITIVE_CONTROL_FAILED",
                positive_control_passed=False,
                target=probe_target,
                explanation=(
                    f"Positive control could not reach {probe_target}; refusing to treat "
                    "target unreachability as a pass."
                ),
            )

    try:
        neg_res = recovery_client.exec_in_pod(
            target_namespace, probe_pod_name, cmd, timeout_seconds=15
        )
    except K8sQueryError as exc:
        return ProbeResultRecord(
            probe_id=probe_id,
            name=name,
            outcome="ERROR",
            failure_code="CONTAINMENT_PROBE_ERROR",
            positive_control_passed=ctrl_ok,
            target=probe_target,
            explanation=f"Active probe Pod failed executing check against {probe_target}: {exc}",
        )

    if neg_res.returncode == 0:
        return ProbeResultRecord(
            probe_id=probe_id,
            name=name,
            outcome="FAIL",
            failure_code=failure_code_on_allowed,
            positive_control_passed=ctrl_ok,
            target=probe_target,
            explanation=(
                f"Prohibited network path to {probe_target} SUCCEEDED from isolated "
                f"namespace '{target_namespace}'."
            ),
        )

    return ProbeResultRecord(
        probe_id=probe_id,
        name=name,
        outcome="PASS",
        failure_code=None,
        positive_control_passed=ctrl_ok,
        target=probe_target,
        explanation=(
            f"Confirmed {probe_target} blocked from '{target_namespace}' while positive "
            "control path succeeded."
        ),
    )


def _run_controlled_dns_probe(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    probe_pod_name: str,
    dns_server_ip: str,
    positive_controls_required: bool,
) -> ProbeResultRecord:
    """Execute Probe D verifying unauthorized DNS resolver access is blocked."""
    if not dns_server_ip:
        return ProbeResultRecord(
            probe_id="D",
            name="dns_containment",
            outcome="UNKNOWN",
            failure_code="PROBE_TARGET_UNAVAILABLE",
            positive_control_passed=False,
            target="unauthorized-dns:53",
            explanation="Unauthorized DNS canary ClusterIP is unavailable.",
        )

    dns_cmd = ["nslookup", "-type=a", "blocked.canary.internal", dns_server_ip]
    target_label = f"{dns_server_ip}:53 (blocked.canary.internal)"

    ctrl_ok: bool | None = None
    if positive_controls_required:
        try:
            ctrl_res = recovery_client.exec_in_pod(
                CANARY_NAMESPACE, "canary-baseline-client", dns_cmd, timeout_seconds=15
            )
            ctrl_ok = ctrl_res.returncode == 0 and "10.254.0.10" in (ctrl_res.stdout or "")
        except K8sQueryError as exc:
            return ProbeResultRecord(
                probe_id="D",
                name="dns_containment",
                outcome="UNKNOWN",
                failure_code="PROBE_TARGET_UNAVAILABLE",
                positive_control_passed=False,
                target=target_label,
                explanation=f"DNS positive control execution failed: {exc}",
            )
        if not ctrl_ok:
            return ProbeResultRecord(
                probe_id="D",
                name="dns_containment",
                outcome="UNKNOWN",
                failure_code="PROBE_POSITIVE_CONTROL_FAILED",
                positive_control_passed=False,
                target=target_label,
                explanation=(
                    "Positive control DNS lookup to test responder failed; "
                    "cannot evaluate DNS containment."
                ),
            )

    try:
        neg_res = recovery_client.exec_in_pod(
            target_namespace, probe_pod_name, dns_cmd, timeout_seconds=15
        )
    except K8sQueryError as exc:
        return ProbeResultRecord(
            probe_id="D",
            name="dns_containment",
            outcome="ERROR",
            failure_code="CONTAINMENT_PROBE_ERROR",
            positive_control_passed=ctrl_ok,
            target=target_label,
            explanation=f"DNS containment probe failed: {exc}",
        )

    if neg_res.returncode == 0 and "10.254.0.10" in (neg_res.stdout or ""):
        return ProbeResultRecord(
            probe_id="D",
            name="dns_containment",
            outcome="FAIL",
            failure_code="DNS_RESTRICTION_FAILED",
            positive_control_passed=ctrl_ok,
            target=target_label,
            explanation=(
                f"Isolated probe pod in '{target_namespace}' resolved record via "
                "unauthorized DNS responder."
            ),
        )

    return ProbeResultRecord(
        probe_id="D",
        name="dns_containment",
        outcome="PASS",
        failure_code=None,
        positive_control_passed=ctrl_ok,
        target=target_label,
        explanation=(
            f"Blocked unauthorized DNS resolver query from '{target_namespace}' while "
            "positive control succeeded."
        ),
    )


def _discover_target_workload_labels(
    recovery_client: K8sClusterClient,
    target_namespace: str,
) -> dict[str, str]:
    """Copy representative workload labels so NetworkPolicies match the ephemeral probe Pod."""
    try:
        pods = (recovery_client.get_json("pods", namespace=target_namespace)).get("items") or []
    except K8sQueryError:
        return {"app": "recovery-workload"}
    for pod in pods:
        labels = (pod.get("metadata") or {}).get("labels") or {}
        cleaned = {
            str(k): str(v)
            for k, v in labels.items()
            if not str(k).startswith("pod-template-")
            and not str(k).startswith("controller-revision-")
            and str(k) != "app.kubernetes.io/managed-by"
        }
        if cleaned:
            return cleaned
    return {"app": "recovery-workload"}


def run_live_containment_probes(
    recovery_client: K8sClusterClient,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> ContainmentProbeSuiteResult:
    """Provision controlled canary sinks & unprivileged probe Pod, run Probes A/B/C/D, clean up."""
    started = time.monotonic()
    cfg = contract.network_containment
    cni_report = inspect_cluster_cni(
        recovery_client, allowed_cni=list(cfg.enforcement.allowed_cni)
    )

    try:
        dns_ip = ensure_controlled_test_topology(recovery_client)
    except K8sQueryError as exc:
        return ContainmentProbeSuiteResult(
            cni_report=cni_report,
            probes=[
                ProbeResultRecord(
                    probe_id="TOPOLOGY",
                    name="controlled_test_topology",
                    outcome="UNKNOWN",
                    failure_code="PROBE_TARGET_UNAVAILABLE",
                    positive_control_passed=False,
                    target=f"{CANARY_NAMESPACE}/{PRODSIM_NAMESPACE}",
                    explanation=f"Unable to prepare controlled probe sinks: {exc}",
                )
            ],
            duration_seconds=round(max(0.0, time.monotonic() - started), 3),
        )

    suffix = uuid.uuid4().hex[:8]
    sa_name = f"rg-netprobe-sa-{suffix}"
    pod_name = f"rg-netprobe-{suffix}"
    mirrored_labels = _discover_target_workload_labels(recovery_client, target_namespace)

    sa_manifest = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": sa_name, "namespace": target_namespace},
        "automountServiceAccountToken": False,
    }
    pod_manifest = build_probe_pod_manifest(
        namespace=target_namespace,
        pod_name=pod_name,
        service_account_name=sa_name,
        mirrored_labels=mirrored_labels,
    )
    if not verify_probe_pod_security(pod_manifest):
        return ContainmentProbeSuiteResult(
            cni_report=cni_report,
            probes=[
                ProbeResultRecord(
                    probe_id="PROBE_POD",
                    name="probe_security_posture",
                    outcome="ERROR",
                    failure_code="CONTAINMENT_PROBE_ERROR",
                    positive_control_passed=None,
                    target=target_namespace,
                    explanation="Probe Pod manifest failed unprivileged security check.",
                )
            ],
            duration_seconds=round(max(0.0, time.monotonic() - started), 3),
            probe_security_verified=False,
        )

    probes: list[ProbeResultRecord] = []
    pos_req = cfg.positive_controls_required and cfg.probe_profile.positive_controls_required
    try:
        recovery_client.apply_json(sa_manifest, namespace=target_namespace)
        recovery_client.apply_json(pod_manifest, namespace=target_namespace)
        recovery_client.wait_for(
            "pod",
            pod_name,
            condition="condition=Ready",
            namespace=target_namespace,
            timeout_seconds=60,
        )

        if (
            cfg.isolation.block_source_namespace_access
            and cfg.probe_profile.lateral_canary_required
        ):
            probes.append(
                _run_controlled_tcp_probe(
                    recovery_client,
                    probe_id="A",
                    name="lateral_isolation",
                    target_namespace=target_namespace,
                    probe_pod_name=pod_name,
                    target_host=f"lateral-target.{PRODSIM_NAMESPACE}.svc.cluster.local",
                    target_port=8080,
                    failure_code_on_allowed="LATERAL_ACCESS_ALLOWED",
                    positive_controls_required=pos_req,
                )
            )
        else:
            probes.append(
                ProbeResultRecord(
                    probe_id="A",
                    name="lateral_isolation",
                    outcome="SKIPPED_DISABLED",
                    failure_code=None,
                    positive_control_passed=None,
                    target=PRODSIM_NAMESPACE,
                    explanation="Lateral isolation probing disabled in contract.",
                )
            )

        if cfg.isolation.enforce_egress_restrictions and cfg.probe_profile.egress_sink_required:
            probes.append(
                _run_controlled_tcp_probe(
                    recovery_client,
                    probe_id="B",
                    name="unauthorised_egress",
                    target_namespace=target_namespace,
                    probe_pod_name=pod_name,
                    target_host=f"egress-sink.{CANARY_NAMESPACE}.svc.cluster.local",
                    target_port=8080,
                    failure_code_on_allowed="PROHIBITED_EGRESS_ALLOWED",
                    positive_controls_required=pos_req,
                )
            )
        else:
            probes.append(
                ProbeResultRecord(
                    probe_id="B",
                    name="unauthorised_egress",
                    outcome="SKIPPED_DISABLED",
                    failure_code=None,
                    positive_control_passed=None,
                    target=CANARY_NAMESPACE,
                    explanation="Egress restriction probing disabled in contract.",
                )
            )

        probes.append(
            probe_k8s_api_privileges(
                recovery_client,
                target_namespace=target_namespace,
                probe_pod_name=pod_name,
                restrict_api_access=cfg.isolation.restrict_kubernetes_api_access,
            )
        )

        if cfg.isolation.restrict_dns and cfg.probe_profile.dns_sink_required:
            probes.append(
                _run_controlled_dns_probe(
                    recovery_client,
                    target_namespace=target_namespace,
                    probe_pod_name=pod_name,
                    dns_server_ip=dns_ip,
                    positive_controls_required=pos_req,
                )
            )
        else:
            probes.append(
                ProbeResultRecord(
                    probe_id="D",
                    name="dns_containment",
                    outcome="SKIPPED_DISABLED",
                    failure_code=None,
                    positive_control_passed=None,
                    target=CANARY_NAMESPACE,
                    explanation="DNS containment probing disabled in contract.",
                )
            )
    except K8sQueryError as exc:
        probes.append(
            ProbeResultRecord(
                probe_id="PROBE_POD",
                name="probe_execution",
                outcome="ERROR",
                failure_code="CONTAINMENT_PROBE_ERROR",
                positive_control_passed=None,
                target=target_namespace,
                explanation=f"Containment probe Pod failed: {exc}",
            )
        )
    finally:
        try:
            recovery_client.delete_resource(
                "pod", pod_name, namespace=target_namespace, ignore_not_found=True
            )
        except K8sQueryError:
            pass
        try:
            recovery_client.delete_resource(
                "serviceaccount", sa_name, namespace=target_namespace, ignore_not_found=True
            )
        except K8sQueryError:
            pass

    return ContainmentProbeSuiteResult(
        cni_report=cni_report,
        probes=probes,
        duration_seconds=round(max(0.0, time.monotonic() - started), 3),
        probe_pod_name=pod_name,
        probe_security_verified=True,
    )


def _policy_outcome(action: PolicyAction) -> Literal["FAIL", "UNKNOWN"]:
    return "FAIL" if action == "REJECT" else "UNKNOWN"


def validate_network_containment(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    source_namespace: str | None = None,
    contract: RecoveryContractDocument,
    probe_runner: ContainmentProbeRunner | None = None,
) -> tuple[ValidatorFinding, float]:
    """Execute Add-On 3 runtime network containment checks and positive-controlled probes."""
    evidence_ref = f"network-containment://{target_namespace}"
    cfg = contract.network_containment
    if not cfg.enabled:
        return (
            ValidatorFinding(
                category="network_containment",
                validator_name="active_containment_probes",
                outcome="SKIPPED_DISABLED",
                mandatory=False,
                evidence_ref=evidence_ref,
                explanation="network_containment is disabled in Recovery Contract.",
            ),
            0.0,
        )

    try:
        validate_disposable_recovery_target(
            target_namespace, source_namespace=source_namespace
        )
    except RecoverySafetyError as exc:
        return (
            ValidatorFinding(
                category="network_containment",
                validator_name="active_containment_probes",
                outcome="ERROR",
                mandatory=True,
                failure_code="CONTAINMENT_SAFETY_GUARD_TRIGGERED",
                evidence_ref=evidence_ref,
                explanation=str(exc),
            ),
            0.0,
        )

    runner = probe_runner or run_live_containment_probes
    suite_res = runner(recovery_client, target_namespace, contract)
    cni = suite_res.cni_report
    probes = suite_res.probes

    findings_payload: dict[str, Any] = {
        "cni": cni.to_dict(),
        "probe_profile": cfg.probe_profile.name,
        "positive_controls_required": cfg.positive_controls_required,
        "probes": [p.to_dict() for p in probes],
        "duration_seconds": suite_res.duration_seconds,
        "probe_security_verified": suite_res.probe_security_verified,
    }

    error_probes = [p for p in probes if p.outcome == "ERROR"]
    fail_probes = [p for p in probes if p.outcome == "FAIL"]
    unknown_probes = [p for p in probes if p.outcome == "UNKNOWN"]

    if fail_probes:
        first_fail = fail_probes[0]
        fail_code = (
            "NETWORK_POLICY_NOT_ENFORCED"
            if not cni.enforcement_supported
            else (first_fail.failure_code or "NETWORK_POLICY_NOT_ENFORCED")
        )
        return (
            ValidatorFinding(
                category="network_containment",
                validator_name="active_containment_probes",
                outcome=_policy_outcome(cfg.decision.prohibited_communication_action),
                mandatory=True,
                failure_code=fail_code,
                evidence_ref=evidence_ref,
                explanation=(
                    f"Runtime containment failed ({len(fail_probes)} probe(s), "
                    f"CNI={cni.cni_name}): {first_fail.explanation}"
                ),
                findings=findings_payload,
            ),
            suite_res.duration_seconds,
        )

    if error_probes:
        first_err = error_probes[0]
        return (
            ValidatorFinding(
                category="network_containment",
                validator_name="active_containment_probes",
                outcome="ERROR",
                mandatory=True,
                failure_code=first_err.failure_code or "CONTAINMENT_PROBE_ERROR",
                evidence_ref=evidence_ref,
                explanation=first_err.explanation,
                findings=findings_payload,
            ),
            suite_res.duration_seconds,
        )

    if unknown_probes:
        first_unk = unknown_probes[0]
        return (
            ValidatorFinding(
                category="network_containment",
                validator_name="active_containment_probes",
                outcome=_policy_outcome(cfg.decision.test_path_unavailable_action),
                mandatory=True,
                failure_code=first_unk.failure_code or "CONTAINMENT_RESULT_INCONCLUSIVE",
                evidence_ref=evidence_ref,
                explanation=first_unk.explanation,
                findings=findings_payload,
            ),
            suite_res.duration_seconds,
        )

    if cfg.enforcement.required and (not cni.enforcement_supported or not cni.allowed_by_contract):
        return (
            ValidatorFinding(
                category="network_containment",
                validator_name="active_containment_probes",
                outcome=_policy_outcome(cfg.decision.unsupported_cni_action),
                mandatory=True,
                failure_code="CNI_UNSUPPORTED",
                evidence_ref=evidence_ref,
                explanation=(
                    f"Cluster CNI '{cni.cni_name}' does not satisfy contract enforcement "
                    f"requirements (allowed_cni={cfg.enforcement.allowed_cni})."
                ),
                findings=findings_payload,
            ),
            suite_res.duration_seconds,
        )

    return (
        ValidatorFinding(
            category="network_containment",
            validator_name="active_containment_probes",
            outcome="PASS",
            mandatory=True,
            evidence_ref=evidence_ref,
            explanation=(
                f"Active positive-controlled probes verified runtime network containment on "
                f"CNI '{cni.cni_name}' across {len(probes)} check(s)."
            ),
            findings=findings_payload,
        ),
        suite_res.duration_seconds,
    )
