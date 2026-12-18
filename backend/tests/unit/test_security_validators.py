"""Unit tests for Kubernetes security, Trivy, Cosign, and suite decision rules."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from app.contracts.contract_engine import load_and_validate_contract
from app.contracts.schemas import RecoveryContractDocument
from app.security.cosign_verifier import verify_images_with_cosign
from app.security.k8s_security_validator import (
    validate_approved_images,
    validate_network_policies,
    validate_rbac,
    validate_security_contexts,
)
from app.security.trivy_scanner import scan_images_with_trivy
from app.validation.base import K8sClusterClient
from app.validation.suite import run_drill_validation_suite

DIGEST_PG = "sha256:" + "a" * 64
DIGEST_GITEA = "sha256:" + "b" * 64


def _contract_with_security(
    *,
    trivy_scan: bool = True,
    cosign_verify: bool = False,
    pin_digest: bool = True,
) -> tuple[RecoveryContractDocument, Any]:
    digest_line = f'image_digest: "{DIGEST_GITEA}"' if pin_digest else ""
    raw = f"""
contract_version: "1.0"
application:
  name: "gitea"
  criticality: "high"
recovery_objectives:
  rto_seconds: 600
  rpo_seconds: 300
components:
  - name: "postgres"
    type: "database"
    criticality: "critical"
    image_reference: "bitnamilegacy/postgresql:17.6.0-debian-12-r4"
  - name: "gitea"
    type: "application"
    criticality: "high"
    image_reference: "docker.gitea.com/gitea:1.27.0-rootless"
    {digest_line}
    depends_on: ["postgres"]
storage:
  required: []
functional_checks: []
data_integrity:
  database_checks: false
  repository_integrity: false
security:
  approved_image_required: true
  enforce_non_root: true
  require_network_policy: true
  trivy_scan: {"true" if trivy_scan else "false"}
  cosign_verify: {"true" if cosign_verify else "false"}
  max_allowed_critical_cves: 0
evidence:
  capture_restore_duration: false
  capture_recovery_point: false
  generate_signed_report: false
"""
    res = load_and_validate_contract(raw)
    assert res.valid and res.document is not None and res.assessment_plan is not None
    return res.document, res.assessment_plan


def _ok_k8s(obj: dict[str, Any]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["kubectl"], 0, json.dumps(obj), "")


def test_approved_image_digest_and_security_context(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    doc, _ = _contract_with_security(pin_digest=True)

    pods_ok = {
        "items": [
            {
                "metadata": {"name": "gitea-0"},
                "spec": {
                    "serviceAccountName": "default",
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
                    "containers": [
                        {
                            "name": "gitea",
                            "image": "docker.gitea.com/gitea:1.27.0-rootless",
                            "securityContext": {"allowPrivilegeEscalation": False},
                        }
                    ],
                },
                "status": {
                    "containerStatuses": [
                        {"name": "gitea", "imageID": f"docker.gitea.com/gitea@{DIGEST_GITEA}"}
                    ]
                },
            }
        ]
    }
    client_ok = K8sClusterClient(
        str(kc), kubectl_binary="kubectl", runner=lambda c, _s, _t: _ok_k8s(pods_ok)
    )
    assert (
        validate_approved_images(
            client_ok, target_namespace="recovery-drill-1", contract=doc
        ).outcome
        == "PASS"
    )
    assert (
        validate_security_contexts(
            client_ok, target_namespace="recovery-drill-1", contract=doc
        ).outcome
        == "PASS"
    )

    # Scenario 8: altered image digest -> FAIL
    pods_tampered = {
        "items": [
            {
                "metadata": {"name": "gitea-0"},
                "spec": {
                    "containers": [
                        {
                            "name": "gitea",
                            "image": "docker.gitea.com/gitea:1.27.0-rootless",
                            "securityContext": {"runAsUser": 0, "privileged": True},
                        }
                    ]
                },
                "status": {
                    "containerStatuses": [
                        {"name": "gitea", "imageID": f"docker.gitea.com/gitea@{DIGEST_PG}"}
                    ]
                },
            }
        ]
    }
    client_bad = K8sClusterClient(
        str(kc), kubectl_binary="kubectl", runner=lambda c, _s, _t: _ok_k8s(pods_tampered)
    )
    img_res = validate_approved_images(
        client_bad, target_namespace="recovery-drill-1", contract=doc
    )
    assert img_res.outcome == "FAIL"
    assert img_res.failure_code == "IMAGE_DIGEST_MISMATCH"

    sc_res = validate_security_contexts(
        client_bad, target_namespace="recovery-drill-1", contract=doc
    )
    assert sc_res.outcome == "FAIL"
    assert sc_res.failure_code == "ROOT_OR_UNHARDENED_CONTAINER"


def test_rbac_and_network_policy_validators(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    doc, _ = _contract_with_security()

    pods = {
        "items": [
            {
                "metadata": {"name": "gitea-0", "labels": {"app": "gitea"}},
                "spec": {"serviceAccountName": "gitea-sa"},
            }
        ]
    }
    state: dict[str, dict[str, Any]] = {
        "pods": pods,
        "roles": {"items": []},
        "rolebindings": {"items": []},
        "clusterroles": {
            "items": [
                {
                    "metadata": {"name": "cluster-admin"},
                    "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
                }
            ]
        },
        "clusterrolebindings": {
            "items": [
                {
                    "metadata": {"name": "bad-sa-binding"},
                    "subjects": [
                        {
                            "kind": "ServiceAccount",
                            "name": "gitea-sa",
                            "namespace": "recovery-drill-1",
                        }
                    ],
                    "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                }
            ]
        },
        "networkpolicies.networking.k8s.io": {"items": []},
    }

    def run(cmd: list[str], _s: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        if "-n" in cmd and cmd[cmd.index("-n") + 1] == "kube-system":
            return _ok_k8s({"items": [{"metadata": {"name": "kindnet-abc"}}]})
        return _ok_k8s(state[res])

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=run)
    rbac_fail = validate_rbac(client, target_namespace="recovery-drill-1")
    assert rbac_fail.outcome == "FAIL"
    assert rbac_fail.failure_code == "EXCESSIVE_RBAC_PERMISSION"

    np_missing = validate_network_policies(
        client, target_namespace="recovery-drill-1", contract=doc
    )
    assert np_missing.outcome == "FAIL"
    assert np_missing.failure_code == "MISSING_NETWORK_POLICY"

    # Covering NetworkPolicy object reports PASS but marks runtime_enforcement_verified=False
    state["clusterrolebindings"] = {"items": []}
    state["networkpolicies.networking.k8s.io"] = {
        "items": [
            {
                "metadata": {"name": "gitea-deny-all"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "gitea"}},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "gitea"}}}]}],
                },
            }
        ]
    }
    assert validate_rbac(client, target_namespace="recovery-drill-1").outcome == "PASS"
    np_ok = validate_network_policies(client, target_namespace="recovery-drill-1", contract=doc)
    assert np_ok.outcome == "PASS"
    assert np_ok.findings["detected_cni"] == "kindnet"
    assert np_ok.findings["runtime_enforcement_verified"] is False


def test_trivy_and_cosign_outcome_classifications(tmp_path: Path) -> None:
    pub_key = tmp_path / "cosign.pub"
    pub_key.write_text("PUBLIC KEY", encoding="utf-8")

    # Trivy disabled -> SKIPPED_DISABLED
    assert scan_images_with_trivy(["gitea:1.27"], enabled=False).outcome == "SKIPPED_DISABLED"

    # Trivy unavailable -> UNKNOWN
    def missing_bin(_cmd: list[str], _t: int) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("no trivy")

    assert (
        scan_images_with_trivy(["gitea:1.27"], enabled=True, runner=missing_bin).outcome
        == "UNKNOWN"
    )

    # Trivy detects critical CVE above limit -> FAIL
    vuln_json = {
        "Results": [
            {"Vulnerabilities": [{"Severity": "CRITICAL"}, {"Severity": "HIGH"}]}
        ]
    }
    trivy_fail = scan_images_with_trivy(
        ["gitea:1.27"],
        enabled=True,
        max_allowed_critical_cves=0,
        runner=lambda c, _t: subprocess.CompletedProcess(c, 0, json.dumps(vuln_json), ""),
    )
    assert trivy_fail.outcome == "FAIL"
    assert trivy_fail.failure_code == "TRIVY_CRITICAL_CVES_EXCEEDED"

    # Trivy clean -> PASS
    trivy_pass = scan_images_with_trivy(
        ["gitea:1.27"],
        enabled=True,
        max_allowed_critical_cves=0,
        runner=lambda c, _t: subprocess.CompletedProcess(c, 0, json.dumps({"Results": []}), ""),
    )
    assert trivy_pass.outcome == "PASS"

    # Cosign checks: disabled, missing key, bad signature, and valid signature
    assert verify_images_with_cosign(["img@sha256:1"], enabled=False).outcome == "SKIPPED_DISABLED"
    assert (
        verify_images_with_cosign(
            ["img@sha256:1"],
            enabled=True,
            cosign_binary="cosign",
            runner=lambda c, _t: subprocess.CompletedProcess(c, 0, "", ""),
        ).outcome
        == "UNKNOWN"
    )
    cosign_fail = verify_images_with_cosign(
        ["img@sha256:1"],
        enabled=True,
        public_key_path=str(pub_key),
        runner=lambda c, _t: subprocess.CompletedProcess(c, 1, "", "Error: no matching signatures"),
    )
    assert cosign_fail.outcome == "FAIL"
    assert cosign_fail.failure_code == "COSIGN_VERIFICATION_FAILED"

    cosign_pass = verify_images_with_cosign(
        ["img@sha256:1"],
        enabled=True,
        public_key_path=str(pub_key),
        runner=lambda c, _t: subprocess.CompletedProcess(c, 0, "Verified OK", ""),
    )
    assert cosign_pass.outcome == "PASS"


def test_suite_acceptance_rejects_missing_evidence_and_rto_violation(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    doc, plan = _contract_with_security(trivy_scan=True, cosign_verify=False, pin_digest=True)

    cluster_state = {
        "pvc": {"items": []},
        "pods": {
            "items": [
                {
                    "metadata": {"name": "gitea-0", "labels": {"app": "gitea"}},
                    "spec": {
                        "serviceAccountName": "default",
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
                        "containers": [
                            {"name": "gitea", "image": "docker.gitea.com/gitea:1.27.0-rootless"}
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
        "services": {
            "items": [{"metadata": {"name": "gitea-http"}, "spec": {"selector": {"app": "gitea"}}}]
        },
        "endpoints": {
            "items": [
                {
                    "metadata": {"name": "gitea-http"},
                    "subsets": [{"addresses": [{"ip": "10.0.0.1"}]}],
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
                    "metadata": {"name": "netpol-gitea"},
                    "spec": {
                        "podSelector": {"matchLabels": {"app": "gitea"}},
                        "policyTypes": ["Ingress"],
                        "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "gitea"}}}]}],
                    },
                }
            ]
        },
    }

    def runner(cmd: list[str], _s: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        if "-n" in cmd and cmd[cmd.index("-n") + 1] == "kube-system":
            return _ok_k8s({"items": [{"metadata": {"name": "calico-node-1"}}]})
        return _ok_k8s(cluster_state[res])

    rec_client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=runner)

    # Missing Trivy (UNKNOWN) + missing source baseline -> MANUAL_REVIEW, NEVER ACCEPT
    out_unknown = run_drill_validation_suite(
        contract_doc=doc,
        assessment_plan=plan,
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        elapsed_rto_seconds=120,
        rpo_seconds=100,
        recovery_client=rec_client,
        source_client=None,
        trivy_runner=lambda _c, _t: (_ for _ in ()).throw(FileNotFoundError("no trivy")),
    )
    assert out_unknown.decision_outcome.decision == "MANUAL_REVIEW"

    # Scenario 14: RTO exceeded + Trivy OK -> REJECT
    out_rto_fail = run_drill_validation_suite(
        contract_doc=doc,
        assessment_plan=plan,
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        elapsed_rto_seconds=9999,
        rpo_seconds=100,
        recovery_client=rec_client,
        source_client=None,
        trivy_runner=lambda c, _t: subprocess.CompletedProcess(
            c, 0, json.dumps({"Results": []}), ""
        ),
    )
    assert out_rto_fail.decision_outcome.decision == "REJECT"
    assert "RTO_EXCEEDED" in out_rto_fail.decision_outcome.triggered_rules

    # All mandatory checks pass -> ACCEPT
    out_accept = run_drill_validation_suite(
        contract_doc=doc,
        assessment_plan=plan,
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        elapsed_rto_seconds=120,
        rpo_seconds=100,
        recovery_client=rec_client,
        source_client=None,
        trivy_runner=lambda c, _t: subprocess.CompletedProcess(
            c, 0, json.dumps({"Results": []}), ""
        ),
    )
    assert out_accept.decision_outcome.decision == "ACCEPT"
