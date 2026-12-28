"""Unit tests for Add-On 3 Runtime Network Containment & CNI Enforcement Probing."""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.contracts.contract_attestation import PublicKeyRegistry
from app.contracts.contract_engine import load_and_validate_contract
from app.contracts.schemas import RecoveryContractDocument
from app.models.security import PvcBaseline
from app.security.containment_prober import (
    CANARY_NAMESPACE,
    CniStatusReport,
    ContainmentProbeSuiteResult,
    ProbeResultRecord,
    build_probe_pod_manifest,
    ensure_controlled_test_topology,
    inspect_cluster_cni,
    run_live_containment_probes,
    validate_network_containment,
    verify_probe_pod_security,
)
from app.security.pvc_forensics import (
    FileManifestEntry,
    PvcSnapshotResult,
    build_baseline_manifest_payload,
    compute_merkle_tree,
    sign_baseline_manifest,
)
from app.validation.base import K8sClusterClient, ValidatorFinding
from app.validation.suite import run_drill_validation_suite

DIGEST_GITEA = "sha256:" + "b" * 64


def _make_contract(
    *,
    enabled: bool = True,
    allowed_cni: list[str] | None = None,
    restrict_api: bool = True,
) -> tuple[RecoveryContractDocument, Any]:
    cnis = allowed_cni or ["calico", "cilium"]
    cni_yaml = "\n".join(f'      - "{c}"' for c in cnis)
    raw = f"""
contract_version: "2.0"
application:
  name: "gitea"
  criticality: "high"
recovery_objectives:
  rto_seconds: 900
  rpo_seconds: 300
components:
  - name: "gitea"
    type: "application"
    criticality: "high"
network_containment:
  enabled: {"true" if enabled else "false"}
  enforcement:
    required: true
    allowed_cni:
{cni_yaml}
  isolation:
    block_source_namespace_access: true
    enforce_egress_restrictions: true
    restrict_dns: true
    restrict_kubernetes_api_access: {"true" if restrict_api else "false"}
  positive_controls_required: true
  decision:
    prohibited_communication_action: "REJECT"
    test_path_unavailable_action: "MANUAL_REVIEW"
    unsupported_cni_action: "MANUAL_REVIEW"
"""
    parsed = load_and_validate_contract(raw)
    assert parsed.valid and parsed.document is not None and parsed.assessment_plan is not None
    return parsed.document, parsed.assessment_plan


def _cni_client(
    tmp_path: Path, kube_pods: list[dict[str, Any]], ds: list[dict[str, Any]]
) -> K8sClusterClient:
    kc = tmp_path / "cni.yaml"
    kc.write_text("c", encoding="utf-8")

    def run(cmd: list[str], _s: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        if res == "pods":
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": kube_pods}), "")
        if res == "daemonsets":
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": ds}), "")
        if res == "nodes":
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": [{}, {}]}), "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": []}), "")

    return K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=run)


def test_cni_detection_distinguishes_enforcing_and_non_enforcing(tmp_path: Path) -> None:
    calico = inspect_cluster_cni(
        _cni_client(
            tmp_path,
            [
                {
                    "metadata": {"name": "calico-node-abc"},
                    "spec": {"containers": [{"image": "docker.io/calico/node:v3.29.1"}]},
                }
            ],
            [{"metadata": {"name": "calico-node"}}],
        ),
        allowed_cni=["calico", "cilium"],
    )
    assert calico.cni_name == "calico"
    assert calico.cni_version == "v3.29.1"
    assert calico.enforcement_supported is True
    assert calico.allowed_by_contract is True

    kindnet = inspect_cluster_cni(
        _cni_client(
            tmp_path,
            [
                {
                    "metadata": {"name": "kindnet-123"},
                    "spec": {
                        "containers": [{"image": "docker.io/kindest/kindnetd:v20260820-69b56db7"}]
                    },
                }
            ],
            [{"metadata": {"name": "kindnet"}}],
        ),
        allowed_cni=["calico", "cilium"],
    )
    assert kindnet.cni_name == "kindnet"
    assert kindnet.enforcement_supported is False
    assert kindnet.allowed_by_contract is False


def test_probe_pod_manifest_security_and_live_runner_outcomes(tmp_path: Path) -> None:
    manifest = build_probe_pod_manifest(
        namespace="recovery-drill-1",
        pod_name="rg-netprobe-1",
        service_account_name="rg-netprobe-sa-1",
        mirrored_labels={"app": "gitea"},
    )
    assert verify_probe_pod_security(manifest) is True
    assert manifest["metadata"]["labels"]["app"] == "gitea"

    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")

    # Modes: enforced | kindnet_leak | pos_ctrl_fail | dns_leak | rbac_fail
    scenario = {"mode": "enforced"}
    deleted: list[tuple[str, str]] = []

    def runner(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "can-i" in cmd:
            if scenario["mode"] == "rbac_fail" and "secrets" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "yes\n", "")
            return subprocess.CompletedProcess(cmd, 1, "no\n", "")
        if "get" in cmd:
            res = cmd[cmd.index("get") + 1]
            ns = cmd[cmd.index("-n") + 1] if "-n" in cmd else None
            if res == "pods" and ns == "kube-system":
                cni_img = (
                    "docker.io/kindest/kindnetd:v2026"
                    if scenario["mode"] == "kindnet_leak"
                    else "docker.io/calico/node:v3.29.1"
                )
                cni_pod = "kindnet-1" if scenario["mode"] == "kindnet_leak" else "calico-node-1"
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "items": [
                                {
                                    "metadata": {"name": cni_pod},
                                    "spec": {"containers": [{"image": cni_img}]},
                                }
                            ]
                        }
                    ),
                    "",
                )
            if res == "pods":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "items": [
                                {
                                    "metadata": {"name": "gitea-0", "labels": {"app": "gitea"}},
                                    "spec": {"serviceAccountName": "gitea-sa"},
                                }
                            ]
                        }
                    ),
                    "",
                )
            if res == "service":
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps({"spec": {"clusterIP": "10.96.250.53"}}), ""
                )
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": []}), "")
        if "apply" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdin_text or "{}", "")
        if "wait" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "condition met", "")
        if "delete" in cmd:
            idx = cmd.index("delete")
            deleted.append((cmd[idx + 1], cmd[idx + 2]))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "exec" in cmd:
            ns = cmd[cmd.index("-n") + 1]
            # Positive control commands run in CANARY_NAMESPACE
            if ns == CANARY_NAMESPACE:
                if scenario["mode"] == "pos_ctrl_fail":
                    return subprocess.CompletedProcess(cmd, 1, "", "connection refused")
                if "nslookup" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "Address: 10.254.0.10\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            # Negative isolation commands run in recovery-drill-1
            if scenario["mode"] == "kindnet_leak":
                if "nslookup" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "Address: 10.254.0.10\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")  # connection unexpectedly worked
            if scenario["mode"] == "dns_leak" and "nslookup" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "Address: 10.254.0.10\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "timed out")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=runner)
    doc, _ = _make_contract(enabled=True)

    # 1. Enforced Calico + positive controls pass + all blocked -> PASS
    suite_pass = run_live_containment_probes(client, "recovery-drill-1", doc)
    assert suite_pass.cni_report.cni_name == "calico"
    assert all(p.outcome == "PASS" for p in suite_pass.probes), suite_pass.probes
    assert {res for res, _ in deleted} == {"pod", "serviceaccount"}
    f_pass, _ = validate_network_containment(
        client, target_namespace="recovery-drill-1", source_namespace="gitea", contract=doc
    )
    assert f_pass.outcome == "PASS"

    # 2. Scenario 17: kindnet allows traffic despite policy -> FAIL (NETWORK_POLICY_NOT_ENFORCED)
    scenario["mode"] = "kindnet_leak"
    f_kindnet, _ = validate_network_containment(
        client, target_namespace="recovery-drill-1", source_namespace="gitea", contract=doc
    )
    assert f_kindnet.outcome == "FAIL"
    assert f_kindnet.failure_code == "NETWORK_POLICY_NOT_ENFORCED"

    # 3. Positive control fails -> UNKNOWN (PROBE_POSITIVE_CONTROL_FAILED), NEVER PASS!
    scenario["mode"] = "pos_ctrl_fail"
    f_pos_fail, _ = validate_network_containment(
        client, target_namespace="recovery-drill-1", source_namespace="gitea", contract=doc
    )
    assert f_pos_fail.outcome == "UNKNOWN"
    assert f_pos_fail.failure_code == "PROBE_POSITIVE_CONTROL_FAILED"

    # 4. DNS leak -> FAIL (DNS_RESTRICTION_FAILED)
    scenario["mode"] = "dns_leak"
    f_dns, _ = validate_network_containment(
        client, target_namespace="recovery-drill-1", source_namespace="gitea", contract=doc
    )
    assert f_dns.outcome == "FAIL" and f_dns.failure_code == "DNS_RESTRICTION_FAILED"

    # 5. RBAC can-i returns yes -> FAIL (RBAC_EXCESSIVE_PERMISSION)
    scenario["mode"] = "rbac_fail"
    f_rbac, _ = validate_network_containment(
        client, target_namespace="recovery-drill-1", source_namespace="gitea", contract=doc
    )
    assert f_rbac.outcome == "FAIL" and f_rbac.failure_code == "RBAC_EXCESSIVE_PERMISSION"

    # 6. Disabled -> SKIPPED_DISABLED
    doc_dis, _ = _make_contract(enabled=False)
    f_dis, _ = validate_network_containment(
        client, target_namespace="recovery-drill-1", source_namespace="gitea", contract=doc_dis
    )
    assert f_dis.outcome == "SKIPPED_DISABLED"

    # 7. Safety guard refuses source namespace
    f_safe, _ = validate_network_containment(
        client, target_namespace="gitea", source_namespace="gitea", contract=doc
    )
    assert f_safe.outcome == "ERROR" and f_safe.failure_code == "CONTAINMENT_SAFETY_GUARD_TRIGGERED"


def test_unsupported_cni_even_without_traffic_leak_never_returns_pass(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    client = K8sClusterClient(str(kc))
    doc, _ = _make_contract(enabled=True)

    # Unsupported CNI yields UNKNOWN (CNI_UNSUPPORTED -> MANUAL_REVIEW)
    res, _ = validate_network_containment(
        client,
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        probe_runner=lambda _c, _ns, _doc: ContainmentProbeSuiteResult(
            cni_report=CniStatusReport(
                cni_name="kindnet",
                cni_version="v2026",
                enforcement_supported=False,
                allowed_by_contract=False,
                cni_pods=["kindnet-1"],
                daemonset_names=["kindnet"],
                node_count=2,
                explanation="kindnet does not enforce NetworkPolicies",
            ),
            probes=[
                ProbeResultRecord(
                    probe_id="C",
                    name="kubernetes_api_privilege",
                    outcome="PASS",
                    failure_code=None,
                    positive_control_passed=True,
                    target="k8s-api",
                    explanation="ok",
                )
            ],
            duration_seconds=1.0,
        ),
    )
    assert res.outcome == "UNKNOWN" and res.failure_code == "CNI_UNSUPPORTED"


def test_full_v2_validation_suite_runs_all_part_x_extensions_to_accept(tmp_path: Path) -> None:
    kc = tmp_path / "full.yaml"
    kc.write_text("r", encoding="utf-8")

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    reg = PublicKeyRegistry()
    reg.register_pem("recoverygate-pvc-baseline-v1", pub_pem)

    app_id = uuid.uuid4()
    pvc_entries = [
        FileManifestEntry(
            path="conf/app.ini",
            file_type="file",
            size=40,
            mode="0644",
            uid=1000,
            gid=1000,
            sha256=f"sha256:{hashlib.sha256(b'ini').hexdigest()}",
        )
    ]
    payload, merkle_root, manifest_hash = build_baseline_manifest_payload(
        application_id=str(app_id),
        policy_id="gitea-data-v1",
        pvc_name="gitea-data",
        version=1,
        excluded_paths=[],
        entries=pvc_entries,
    )
    baseline = PvcBaseline(
        id=uuid.uuid4(),
        application_id=app_id,
        policy_id="gitea-data-v1",
        pvc_name="gitea-data",
        version=1,
        merkle_root=merkle_root,
        manifest_hash=manifest_hash,
        signature=sign_baseline_manifest(payload, priv_pem),
        signer_key_id="recoverygate-pvc-baseline-v1",
        approval_status="approved",
        excluded_paths=[],
        file_tree_metadata={
            "canonicalization": payload["canonicalization"],
            "entries": payload["entries"],
        },
        approved_at=datetime.now(UTC),
    )

    raw_contract = f"""
contract_version: "2.0"
application:
  name: "gitea"
  criticality: "high"
recovery_objectives:
  rto_seconds: 900
  rpo_seconds: 300
components:
  - name: "gitea"
    type: "application"
    criticality: "high"
    image_reference: "docker.gitea.com/gitea:1.27.0-rootless"
    image_digest: "{DIGEST_GITEA}"
storage:
  required: ["gitea-data"]
data_integrity:
  database_checks: false
  repository_integrity: false
security:
  approved_image_required: true
  enforce_non_root: true
  require_network_policy: true
  trivy_scan: false
  cosign_verify: false
evidence:
  capture_restore_duration: true
  capture_recovery_point: true
  generate_signed_report: false
pvc_forensics:
  enabled: true
  baseline:
    required: true
    policy_id: "gitea-data-v1"
    signed_manifest_required: true
    baseline_manifest_hash: "{manifest_hash}"
network_containment:
  enabled: true
  enforcement:
    required: true
    allowed_cni: ["calico"]
secret_lineage:
  enabled: true
blast_radius:
  enabled: true
"""
    parsed = load_and_validate_contract(raw_contract)
    assert parsed.valid and parsed.document is not None and parsed.assessment_plan is not None

    hmac_key = (b"v2-suite-hmac-key-bytes-32-chars!!", "recoverygate-fingerprint-key-v1")
    secret_b64 = base64.b64encode(b"gitea-db-pass").decode("ascii")
    cluster_state: dict[str, Any] = {
        "pvc": {
            "items": [
                {
                    "metadata": {"name": "gitea-data", "uid": "pvc-uid-1"},
                    "status": {"phase": "Bound"},
                }
            ]
        },
        "pods": {
            "items": [
                {
                    "metadata": {"name": "gitea-0", "labels": {"app": "gitea"}},
                    "spec": {
                        "serviceAccountName": "default",
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
                        "volumes": [
                            {"name": "data", "persistentVolumeClaim": {"claimName": "gitea-data"}}
                        ],
                        "containers": [
                            {
                                "name": "gitea",
                                "image": "docker.gitea.com/gitea:1.27.0-rootless",
                                "env": [
                                    {
                                        "name": "DB_PASS",
                                        "valueFrom": {
                                            "secretKeyRef": {"name": "gitea-db", "key": "password"}
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                    "status": {
                        "conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [
                            {"name": "gitea", "imageID": f"docker.gitea.com/gitea@{DIGEST_GITEA}"}
                        ],
                    },
                }
            ]
        },
        "deployments": {"items": []},
        "statefulsets": {"items": []},
        "cronjobs": {"items": []},
        "jobs": {"items": []},
        "ingresses": {"items": []},
        "services": {
            "items": [
                {
                    "metadata": {"name": "gitea-http"},
                    "spec": {"selector": {"app": "gitea"}, "ports": [{"port": 3000}]},
                }
            ]
        },
        "endpoints": {
            "items": [
                {
                    "metadata": {"name": "gitea-http"},
                    "subsets": [{"addresses": [{"ip": "10.0.0.1"}]}],
                }
            ]
        },
        "configmaps": {"items": []},
        "secrets": {
            "items": [
                {
                    "metadata": {"name": "gitea-db", "uid": "sec-uid-1"},
                    "type": "Opaque",
                    "data": {"password": secret_b64},
                }
            ]
        },
        "roles": {"items": []},
        "rolebindings": {"items": []},
        "clusterroles": {"items": []},
        "clusterrolebindings": {"items": []},
        "networkpolicies.networking.k8s.io": {
            "items": [
                {
                    "metadata": {"name": "gitea-isolation"},
                    "spec": {
                        "podSelector": {"matchLabels": {"app": "gitea"}},
                        "policyTypes": ["Ingress", "Egress"],
                        "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "gitea"}}}]}],
                    },
                }
            ]
        },
    }

    def runner(cmd: list[str], _s: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        if "-n" in cmd and cmd[cmd.index("-n") + 1] == "kube-system":
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"items": [{"metadata": {"name": "calico-node-1"}}]}), ""
            )
        return subprocess.CompletedProcess(cmd, 0, json.dumps(cluster_state[res]), "")

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=runner)

    out = run_drill_validation_suite(
        contract_doc=parsed.document,
        assessment_plan=parsed.assessment_plan,
        target_namespace="recovery-drill-v2",
        source_namespace="gitea",
        elapsed_rto_seconds=90,
        rpo_seconds=60,
        recovery_client=client,
        source_client=client,
        application_id=str(app_id),
        pvc_baselines=[baseline],
        baseline_key_registry=reg,
        pvc_inspector=lambda _c, ns, pvc, excl, _t: PvcSnapshotResult(
            pvc_name=pvc,
            namespace=ns,
            entries=compute_merkle_tree(pvc_entries, excluded_paths=excl)[1],
            excluded_paths=excl,
            merkle_root=merkle_root,
            scan_duration_seconds=1.0,
        ),
        hmac_key_material=hmac_key,
        containment_probe_runner=lambda _c, _ns, _d: ContainmentProbeSuiteResult(
            cni_report=CniStatusReport(
                cni_name="calico",
                cni_version="v3.29.1",
                enforcement_supported=True,
                allowed_by_contract=True,
                cni_pods=["calico-node-1"],
                daemonset_names=["calico-node"],
                node_count=1,
                explanation="ok",
            ),
            probes=[
                ProbeResultRecord("A", "lateral_isolation", "PASS", None, True, "prod-sim", "ok"),
                ProbeResultRecord("B", "unauthorised_egress", "PASS", None, True, "canary", "ok"),
                ProbeResultRecord("C", "kubernetes_api_privilege", "PASS", None, True, "api", "ok"),
                ProbeResultRecord("D", "dns_containment", "PASS", None, True, "dns", "ok"),
            ],
            duration_seconds=2.0,
        ),
        existing_observations=[
            ValidatorFinding("attestation", "contract_signature", "PASS", True, "c://sig", "ok"),
            ValidatorFinding(
                "attestation", "anti_replay_challenge", "PASS", True, "c://nonce", "ok"
            ),
        ],
    )
    assert out.decision_outcome.decision == "ACCEPT"
    assert out.pvc_scan_duration_seconds == 1
    assert out.network_probe_duration_seconds == 2


def test_ensure_topology_recreates_completed_canary_pod(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    deleted: list[tuple[str, str]] = []

    def runner(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            res = cmd[cmd.index("get") + 1]
            if res == "pod" and "canary-baseline-client" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    json.dumps(
                        {
                            "metadata": {"name": "canary-baseline-client"},
                            "status": {"phase": "Succeeded"},
                        }
                    ),
                    "",
                )
            if res == "service":
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps({"spec": {"clusterIP": "10.96.250.53"}}), ""
                )
        if "delete" in cmd:
            idx = cmd.index("delete")
            deleted.append((cmd[idx + 1], cmd[idx + 2]))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "apply" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdin_text or "{}", "")
        if "wait" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "condition met", "")
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=runner)
    dns_ip = ensure_controlled_test_topology(client)
    assert dns_ip == "10.96.250.53"
    assert ("pod", "canary-baseline-client") in deleted
