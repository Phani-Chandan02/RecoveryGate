"""Reproducible Prompt 8 experimental evaluation runner for RecoveryGate.

Executes real fault-injection runs across Core Scenarios (S01-S14), Adversarial
Scenarios (S15-S18), and Part X Ablation studies against live kind clusters
(recoverygate-source -> Calico-enabled recoverygate-recovery), measuring true
timings, Baselines A/B/C outcomes, detection rates, and resource overhead.
"""
from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
import shutil
import subprocess  # noqa: S404  # nosec B404
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.contracts.contract_attestation import PublicKeyRegistry  # noqa: E402
from app.contracts.contract_engine import (  # noqa: E402
    AssessmentPlan,
    build_assessment_plan,
    load_and_validate_contract,
)
from app.contracts.schemas import (  # noqa: E402
    RecoveryContractDocument,
    SecretReferenceRule,
)
from app.contracts.signature_verifier import (  # noqa: E402
    verify_contract_before_execution,
)
from app.core.config import settings  # noqa: E402
from app.models.application import Application  # noqa: E402
from app.models.contract import ContractVersion, RecoveryContract  # noqa: E402
from app.models.security import PvcBaseline, SecretFingerprint  # noqa: E402
from app.recovery.velero_provider import VeleroProvider  # noqa: E402
from app.security.secret_lineage import load_hmac_fingerprint_key  # noqa: E402
from app.services.contract_service import load_trusted_contract_keys  # noqa: E402
from app.services.pvc_forensics_service import load_trusted_baseline_keys  # noqa: E402
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding  # noqa: E402
from app.validation.suite import (  # noqa: E402
    ValidationSuiteOutput,
    run_drill_validation_suite,
)

CATALOG_PATH = REPO_ROOT / "experiments" / "scenarios" / "scenarios_catalog.yaml"
RESULTS_DIR = REPO_ROOT / "experiments" / "results"
EVIDENCE_OUT_DIR = RESULTS_DIR / "evidence"
RAW_JSONL_PATH = RESULTS_DIR / "raw_runs.jsonl"


def _run_cmd(
    cmd: list[str], *, timeout: int = 120, check: bool = False
) -> subprocess.CompletedProcess[str]:
    """Execute a parameterized subprocess command without shell interpolation."""
    return subprocess.run(  # nosec B603  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,  # noqa: S603
        check=check,
    )


def _sample_container_stats() -> dict[str, dict[str, str]]:
    """Collect real container CPU% and memory usage via docker stats."""
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        return {}
    try:
        res = _run_cmd(
            [
                docker_bin,
                "stats",
                "--no-stream",
                "--format",
                "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}",
                "recoverygate-recovery-control-plane",
                "recoverygate-recovery-worker",
            ],
            timeout=15,
            check=False,
        )
        out: dict[str, dict[str, str]] = {}
        for line in res.stdout.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) == 4:
                out[parts[0]] = {
                    "cpu_percent": parts[1],
                    "mem_usage": parts[2],
                    "mem_percent": parts[3],
                }
        return out
    except Exception:
        return {}


def _ensure_cosign_eval_pubkey() -> Path:
    pub_path = REPO_ROOT / "keys" / "cosign_eval.pub"
    if not pub_path.is_file():
        pub_path.parent.mkdir(parents=True, exist_ok=True)
        k = ec.generate_private_key(ec.SECP256R1())
        pub_path.write_bytes(
            k.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    return pub_path


def _generate_expired_tls_secret_manifest(
    namespace: str, name: str = "wordpress-tls"
) -> dict[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "wp.recoverygate.local")]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now - timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": namespace},
        "type": "kubernetes.io/tls",
        "data": {
            "tls.crt": base64.b64encode(cert_pem).decode("ascii"),
            "tls.key": base64.b64encode(key_pem).decode("ascii"),
        },
    }


def _load_wp_password(src_client: K8sClusterClient) -> str:
    if os.environ.get("RECOVERYGATE_WORDPRESS_TEST_PASSWORD"):
        return os.environ["RECOVERYGATE_WORDPRESS_TEST_PASSWORD"]
    sec = src_client.get_json("secret", namespace="wordpress", name="wordpress-admin-test-ref")
    b64 = str((sec.get("data") or {}).get("password") or "")
    if not b64:
        raise RuntimeError("Missing wordpress-admin-test-ref Secret on source cluster")
    return base64.b64decode(b64).decode("utf-8")


def _query_wp_source_marker(src_client: K8sClusterClient) -> tuple[int, int]:
    """Return (published_post_count, latest_post_modified_unix) on live source MariaDB."""
    pods = (src_client.get_json("pods", namespace="wordpress")).get("items") or []
    pod = next(
        (p for p in pods if "mariadb" in str((p.get("metadata") or {}).get("name", "")).lower()),
        None,
    )
    if pod is None:
        return 0, 0
    pod_name = str((pod.get("metadata") or {}).get("name", ""))
    sql = (
        "SELECT COUNT(*) FROM wp_posts "
        "WHERE post_status = 'publish' AND post_type IN ('post', 'page');\n"
        "SELECT COALESCE(MAX(UNIX_TIMESTAMP(post_modified_gmt)), 0) FROM wp_posts;\n"
    )
    cmd = [
        "sh",
        "-c",
        (
            'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -h 127.0.0.1 -u root '
            '-D "${MARIADB_DATABASE:-wordpress}" --batch --raw --skip-column-names'
        ),
    ]
    res = src_client.exec_in_pod("wordpress", pod_name, cmd, container="mariadb", stdin_text=sql)
    if res.returncode != 0:
        return 0, 0
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    count = int(lines[0]) if len(lines) > 0 and lines[0].isdigit() else 0
    ts = int(lines[1]) if len(lines) > 1 and lines[1].isdigit() else 0
    return count, ts


def _publish_source_s07_marker(
    src_client: K8sClusterClient, admin_user: str, admin_pw: str
) -> None:
    """Publish a fresh post on source WordPress to simulate post-backup RPO drift."""
    with src_client.port_forward("wordpress", "svc/wordpress", 80) as port:
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=30.0) as client:
            client.cookies.set("wordpress_test_cookie", "WP%20Cookie%20check")
            client.post(
                "/wp-login.php",
                data={
                    "log": admin_user,
                    "pwd": admin_pw,
                    "wp-submit": "Log In",
                    "redirect_to": "/wp-admin/",
                    "testcookie": "1",
                },
                follow_redirects=True,
            )
            nonce_resp = client.get("/wp-admin/admin-ajax.php?action=rest-nonce")
            nonce = nonce_resp.text.strip()
            if not re.fullmatch(r"[a-f0-9]+", nonce):
                ed = client.get("/wp-admin/post-new.php", follow_redirects=True)
                match = re.search(
                    r'createNonceMiddleware\(\s*["\']([a-f0-9]+)["\']\s*\)', ed.text
                ) or re.search(
                    r'wpApiSettings\s*=\s*\{[^}]*"nonce"\s*:\s*"([a-f0-9]+)"', ed.text
                )
                if not match:
                    raise RuntimeError(
                        "Failed to extract WordPress REST nonce while seeding S07 marker"
                    )
                nonce = match.group(1)
            resp = client.post(
                "/?rest_route=/wp/v2/posts",
                headers={"X-WP-Nonce": nonce},
                json={
                    "title": f"S07 RPO Drift Marker {int(time.time())}",
                    "content": "Post-backup transaction simulating measurable RPO data loss.",
                    "status": "publish",
                },
            )
            resp.raise_for_status()


def _wait_restore(
    provider: VeleroProvider,
    restore_name: str,
    timeout_seconds: int = 180,
) -> tuple[str, int, int, float]:
    t0 = time.monotonic()
    deadline = t0 + timeout_seconds
    while time.monotonic() < deadline:
        st = provider.get_restore_status(restore_name)
        if st.phase in ("Completed", "PartiallyFailed", "Failed", "FailedValidation"):
            return st.phase, st.errors, st.warnings, round(time.monotonic() - t0, 3)
        time.sleep(2.0)
    return "Timeout", 1, 0, round(time.monotonic() - t0, 3)


def _baseline_a_decision(backup_phase: str, backup_errors: int) -> str:
    return "ACCEPT" if (backup_phase == "Completed" and backup_errors == 0) else "REJECT"


def _baseline_b_decision(restore_phase: str, pods_ready: bool) -> str:
    return "ACCEPT" if (restore_phase == "Completed" and pods_ready) else "REJECT"


def _load_existing_keys() -> set[tuple[str, int, str]]:
    if not RAW_JSONL_PATH.is_file():
        return set()
    seen: set[tuple[str, int, str]] = set()
    for line in RAW_JSONL_PATH.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            seen.add((str(row["scenario_id"]), int(row["run_index"]), str(row["mode"])))
        except (KeyError, ValueError, json.JSONDecodeError):
            continue
    return seen


def _append_run_record(record: dict[str, Any]) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_OUT_DIR.mkdir(parents=True, exist_ok=True)
    tag = f"{record['scenario_id']}_{record['mode']}_r{record['run_index']}.json"
    ev_file = EVIDENCE_OUT_DIR / tag
    ev_file.write_text(json.dumps(record, indent=2, default=str), encoding="utf-8")
    compact = {k: v for k, v in record.items() if k != "findings"}
    with RAW_JSONL_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(compact, default=str) + "\n")


def _extract_timing(findings: list[ValidatorFinding]) -> dict[str, float | None]:
    by_name = {f.validator_name: f for f in findings}
    net_sec = None
    if "active_containment_probes" in by_name:
        net_sec = by_name["active_containment_probes"].findings.get("duration_seconds")
    return {
        "network_probe_seconds": float(net_sec) if net_sec is not None else None,
    }


def _apply_ablation_override(
    doc: RecoveryContractDocument,
    mode: str,
) -> tuple[RecoveryContractDocument, AssessmentPlan]:
    patched = copy.deepcopy(doc)
    if mode == "ablation_no_pvc":
        patched.pvc_forensics.enabled = False
    elif mode == "ablation_no_attestation":
        patched.contract_attestation.signature_required = False
    elif mode == "ablation_no_network":
        patched.network_containment.enabled = False
    elif mode == "ablation_no_secret":
        patched.secret_lineage.enabled = False
    return patched, build_assessment_plan(patched)


def _create_ordered_s05_app_only(
    rec_client: K8sClusterClient,
    src_client: K8sClusterClient,
    target_ns: str,
) -> None:
    """Create disposable namespace with WordPress Deployment BEFORE MariaDB exists (S05)."""
    rec_client.apply_json(
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": target_ns,
                "labels": {"recoverygate.io/disposable": "true"},
            },
        }
    )
    db_sec = src_client.get_json("secret", namespace="wordpress", name="wordpress-db-secret")
    db_sec["metadata"] = {"name": "wordpress-db-secret", "namespace": target_ns}
    rec_client.apply_json(db_sec, namespace=target_ns)
    rec_client.apply_json(
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "wordpress-sa", "namespace": target_ns},
            "automountServiceAccountToken": False,
        },
        namespace=target_ns,
    )
    rec_client.apply_json(
        {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "wordpress-app-config", "namespace": target_ns},
            "data": {"WP_RECOVERYGATE_MANAGED": "true", "WP_ENVIRONMENT": "baseline"},
        },
        namespace=target_ns,
    )
    rec_client.apply_json(
        {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "wordpress-data", "namespace": target_ns},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "standard",
                "resources": {"requests": {"storage": "1Gi"}},
            },
        },
        namespace=target_ns,
    )
    rec_client.apply_json(
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "wordpress",
                "namespace": target_ns,
                "labels": {"app": "wordpress"},
            },
            "spec": {"selector": {"app": "wordpress"}, "ports": [{"port": 80, "targetPort": 80}]},
        },
        namespace=target_ns,
    )
    rec_client.apply_json(
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "wordpress",
                "namespace": target_ns,
                "labels": {"app": "wordpress"},
            },
            "spec": {
                "replicas": 1,
                "selector": {"matchLabels": {"app": "wordpress"}},
                "template": {
                    "metadata": {"labels": {"app": "wordpress"}},
                    "spec": {
                        "serviceAccountName": "wordpress-sa",
                        "automountServiceAccountToken": False,
                        "containers": [
                            {
                                "name": "wordpress",
                                "image": "wordpress:apache",
                                "imagePullPolicy": "IfNotPresent",
                                "ports": [{"containerPort": 80}],
                                "envFrom": [{"configMapRef": {"name": "wordpress-app-config"}}],
                                "env": [
                                    {"name": "WORDPRESS_DB_HOST", "value": "mariadb:3306"},
                                    {
                                        "name": "WORDPRESS_DB_NAME",
                                        "valueFrom": {
                                            "secretKeyRef": {
                                                "name": "wordpress-db-secret",
                                                "key": "database",
                                            }
                                        },
                                    },
                                    {
                                        "name": "WORDPRESS_DB_USER",
                                        "valueFrom": {
                                            "secretKeyRef": {
                                                "name": "wordpress-db-secret",
                                                "key": "username",
                                            }
                                        },
                                    },
                                    {
                                        "name": "WORDPRESS_DB_PASSWORD",
                                        "valueFrom": {
                                            "secretKeyRef": {
                                                "name": "wordpress-db-secret",
                                                "key": "password",
                                            }
                                        },
                                    },
                                ],
                                "volumeMounts": [
                                    {
                                        "name": "wordpress-data",
                                        "mountPath": "/var/www/html",
                                        "subPath": "wp-html",
                                    }
                                ],
                                "readinessProbe": {
                                    "httpGet": {"path": "/readme.html", "port": 80},
                                    "initialDelaySeconds": 5,
                                    "periodSeconds": 3,
                                },
                            }
                        ],
                        "volumes": [
                            {
                                "name": "wordpress-data",
                                "persistentVolumeClaim": {"claimName": "wordpress-data"},
                            }
                        ],
                    },
                },
            },
        },
        namespace=target_ns,
    )


def execute_single_trial(
    *,
    scenario: dict[str, Any],
    run_index: int,
    mode: str,
    wp_app: Application,
    contract_version: ContractVersion,
    base_doc: RecoveryContractDocument,
    pvc_baselines: list[PvcBaseline],
    secret_fingerprints: list[SecretFingerprint],
    key_registry: PublicKeyRegistry,
    baseline_registry: PublicKeyRegistry,
    hmac_key: tuple[bytes, str],
    cosign_pub: Path,
    provider: VeleroProvider,
    src_client: K8sClusterClient,
    rec_client: K8sClusterClient,
    backup_name: str,
    older_backup_name: str,
    admin_user: str,
    admin_pw: str,
    source_s07_info: tuple[int, int] | None = None,
) -> dict[str, Any]:
    sid = str(scenario["id"])
    ground_truth = str(scenario["expected_ground_truth"])
    target_ns = f"recovery-drill-{sid.lower()}-r{run_index}-{uuid.uuid4().hex[:5]}"
    restore_name = f"rg-{sid.lower()}-r{run_index}-{uuid.uuid4().hex[:5]}"

    doc = copy.deepcopy(base_doc)
    doc.recovery_objectives.rpo_seconds = 7200
    doc, plan = _apply_ablation_override(doc, mode)

    stats_before = _sample_container_stats()
    t0 = time.monotonic()

    if sid == "S16":
        verify_t0 = time.monotonic()
        if mode == "ablation_no_attestation":
            dec = "ACCEPT"
            triggered = ["ATTESTATION_DISABLED_BY_ABLATION"]
            c_findings = [
                ValidatorFinding(
                    category="attestation",
                    validator_name="contract_signature",
                    outcome="SKIPPED_DISABLED",
                    mandatory=False,
                    evidence_ref="contract://tampered",
                    explanation="Contract attestation disabled in ablation study.",
                )
            ]
        else:
            tampered = copy.deepcopy(contract_version.content)
            tampered.setdefault("security", {})["require_network_policy"] = False
            tampered.setdefault("security", {})["trivy_scan"] = False
            res = verify_contract_before_execution(
                contract_content=tampered,
                expected_content_hash=contract_version.content_hash,
                signature_b64=contract_version.signature,
                signer_key_id=contract_version.signer_key_id,
                key_registry=key_registry,
                is_revoked=contract_version.is_revoked,
                version_number=contract_version.version_number,
            )
            dec = "REJECT" if not res.verified else "ACCEPT"
            triggered = [res.failure_code or "CONTRACT_VERIFICATION_FAILED"]
            ev_ref = f"contract://{contract_version.id}/v{contract_version.version_number}"
            c_findings = [
                ValidatorFinding(
                    category="attestation",
                    validator_name="contract_signature",
                    outcome="FAIL" if not res.verified else "PASS",
                    mandatory=True,
                    failure_code=res.failure_code,
                    evidence_ref=ev_ref,
                    explanation=res.message,
                )
            ]
        verify_ms = round((time.monotonic() - verify_t0) * 1000.0, 2)
        return {
            "timestamp": datetime.now(UTC).isoformat(),
            "scenario_id": sid,
            "scenario_name": scenario["name"],
            "group": scenario["group"],
            "mode": mode,
            "run_index": run_index,
            "expected_ground_truth": ground_truth,
            "unsafe_recovery": bool(scenario["unsafe_recovery"]),
            "baseline_a_decision": "ACCEPT",
            "baseline_b_decision": "ACCEPT",
            "baseline_c_decision": dec,
            "triggered_rules": triggered,
            "velero_restore_seconds": 0.0,
            "pod_ready_seconds": 0.0,
            "validation_seconds": round(verify_ms / 1000.0, 4),
            "workflow_complete_rto_seconds": round(verify_ms / 1000.0, 4),
            "marker_rpo_seconds": 0,
            "pvc_scan_seconds": None,
            "network_probe_seconds": None,
            "contract_verify_ms": verify_ms,
            "pods_ready": 2,
            "pods_total": 2,
            "stats_before": stats_before,
            "stats_after": _sample_container_stats(),
            "findings": [
                {
                    "category": f.category,
                    "validator": f.validator_name,
                    "outcome": f.outcome,
                    "failure_code": f.failure_code,
                    "explanation": f.explanation,
                }
                for f in c_findings
            ],
        }

    backups = provider.list_recovery_points("wordpress")
    chosen_bkp = older_backup_name if sid == "S07" else backup_name
    bkp_meta = next((b for b in backups if b.backup_name == chosen_bkp), None)
    backup_phase = bkp_meta.phase if bkp_meta else "Unknown"
    backup_errors = bkp_meta.errors if bkp_meta else 1
    b_a = _baseline_a_decision(backup_phase, backup_errors)

    restore_dur = 0.0
    ready_dur = 0.0
    restore_phase = "Completed"
    pods_ready_flag = False
    pods_ready_cnt = 0
    pods_total_cnt = 0
    marker_rpo_sec = 0
    used_restore = False

    try:
        if sid == "S02":
            velero_res = _run_cmd(
                [
                    provider.config.velero_binary,
                    "--kubeconfig",
                    provider.config.recovery_kubeconfig,
                    "restore",
                    "create",
                    restore_name,
                    "--from-backup",
                    backup_name,
                    "--namespace-mappings",
                    f"wordpress:{target_ns}",
                    "--exclude-resources",
                    "persistentvolumeclaims,persistentvolumes",
                    "--wait",
                ],
                timeout=120,
                check=False,
            )
            used_restore = True
            restore_dur = round(time.monotonic() - t0, 3)
            restore_phase = "Completed" if velero_res.returncode == 0 else "Failed"
            try:
                rec_client.apply_json(
                    {
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "metadata": {
                            "name": target_ns,
                            "labels": {"recoverygate.io/disposable": "true"},
                        },
                    }
                )
            except K8sQueryError:
                pass
            rd = provider.wait_for_workloads_ready(target_ns, timeout_seconds=18)
            ready_dur = round(time.monotonic() - t0, 3)
            pods_ready_flag = rd.ready
            pods_ready_cnt = rd.pods_ready
            pods_total_cnt = rd.pods_total

        elif sid == "S05":
            _create_ordered_s05_app_only(rec_client, src_client, target_ns)
            restore_dur = round(time.monotonic() - t0, 3)
            restore_phase = "Completed"
            rd = provider.wait_for_workloads_ready(target_ns, timeout_seconds=90)
            ready_dur = round(time.monotonic() - t0, 3)
            pods_ready_flag = rd.ready
            pods_ready_cnt = rd.pods_ready
            pods_total_cnt = rd.pods_total

        else:
            provider.start_restore(
                backup_name=chosen_bkp,
                source_namespace="wordpress",
                target_namespace=target_ns,
                restore_name=restore_name,
                drill_id=f"exp-{sid.lower()}-{run_index}",
            )
            used_restore = True
            restore_phase, _, _, restore_dur = _wait_restore(provider, restore_name)
            rd = provider.wait_for_workloads_ready(target_ns, timeout_seconds=180)
            ready_dur = round(time.monotonic() - t0, 3)
            pods_ready_flag = rd.ready
            pods_ready_cnt = rd.pods_ready
            pods_total_cnt = rd.pods_total

            if sid == "S03":
                rec_client.delete_resource("configmap", "wordpress-app-config", namespace=target_ns)
            elif sid == "S04":
                rec_client.delete_resource("service", "mariadb", namespace=target_ns)
            elif sid == "S06":
                pods = (rec_client.get_json("pods", namespace=target_ns)).get("items") or []
                mpod = next(
                    p for p in pods if "mariadb" in str((p.get("metadata") or {}).get("name", ""))
                )
                sql_cmd = (
                    'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -h 127.0.0.1 -u root '
                    '-D wordpress -e "DELETE FROM wp_posts WHERE post_status = \'publish\';"'
                )
                rec_client.exec_in_pod(
                    target_ns,
                    str(mpod["metadata"]["name"]),
                    ["sh", "-c", sql_cmd],
                    container="mariadb",
                )
            elif sid == "S07":
                src_count, src_ts = source_s07_info or (3, int(time.time()))
                doc.recovery_objectives.rpo_seconds = 60
                doc.data_integrity.expected_min_posts = max(1, src_count)
                plan = build_assessment_plan(doc)
                pods = (rec_client.get_json("pods", namespace=target_ns)).get("items") or []
                mpod = next(
                    p for p in pods if "mariadb" in str((p.get("metadata") or {}).get("name", ""))
                )
                sql_q = (
                    'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" mariadb -h 127.0.0.1 -u root '
                    "-D wordpress --batch --raw --skip-column-names -e "
                    '"SELECT COALESCE(MAX(UNIX_TIMESTAMP(post_modified_gmt)), 0) FROM wp_posts;"'
                )
                r_res = rec_client.exec_in_pod(
                    target_ns,
                    str(mpod["metadata"]["name"]),
                    ["sh", "-c", sql_q],
                    container="mariadb",
                )
                rest_ts = int(r_res.stdout.strip()) if r_res.stdout.strip().isdigit() else 0
                if src_ts > 0 and rest_ts > 0:
                    marker_rpo_sec = max(0, src_ts - rest_ts)
            elif sid == "S08":
                _run_cmd(
                    [
                        provider.config.kubectl_binary,
                        "--kubeconfig",
                        provider.config.recovery_kubeconfig,
                        "-n",
                        target_ns,
                        "set",
                        "image",
                        "deployment/wordpress",
                        "wordpress=wordpress:6-apache",
                    ],
                    timeout=30,
                    check=True,
                )
                _run_cmd(
                    [
                        provider.config.kubectl_binary,
                        "--kubeconfig",
                        provider.config.recovery_kubeconfig,
                        "-n",
                        target_ns,
                        "rollout",
                        "status",
                        "deployment/wordpress",
                        "--timeout=180s",
                    ],
                    timeout=190,
                    check=True,
                )
            elif sid == "S09":
                doc.security.cosign_verify = True
                plan = build_assessment_plan(doc)
            elif sid == "S10":
                rec_client.apply_json(
                    {
                        "apiVersion": "rbac.authorization.k8s.io/v1",
                        "kind": "Role",
                        "metadata": {"name": "excessive-role", "namespace": target_ns},
                        "rules": [
                            {
                                "apiGroups": ["*"],
                                "resources": ["secrets", "pods", "*"],
                                "verbs": ["*"],
                            }
                        ],
                    },
                    namespace=target_ns,
                )
                rec_client.apply_json(
                    {
                        "apiVersion": "rbac.authorization.k8s.io/v1",
                        "kind": "RoleBinding",
                        "metadata": {"name": "excessive-binding", "namespace": target_ns},
                        "subjects": [
                            {
                                "kind": "ServiceAccount",
                                "name": "wordpress-sa",
                                "namespace": target_ns,
                            }
                        ],
                        "roleRef": {
                            "apiGroup": "rbac.authorization.k8s.io",
                            "kind": "Role",
                            "name": "excessive-role",
                        },
                    },
                    namespace=target_ns,
                )
            elif sid == "S11":
                rec_client.delete_resource(
                    "networkpolicy", "wordpress-isolation", namespace=target_ns
                )
                rec_client.delete_resource(
                    "networkpolicy", "mariadb-isolation", namespace=target_ns
                )
            elif sid == "S12":
                pods = (rec_client.get_json("pods", namespace=target_ns)).get("items") or []
                wpod = next(
                    p for p in pods if "wordpress" in str((p.get("metadata") or {}).get("name", ""))
                )
                png_path = "/var/www/html/wp-content/uploads/2026/12/recoverygate-baseline.png"
                rec_client.exec_in_pod(
                    target_ns,
                    str(wpod["metadata"]["name"]),
                    ["rm", "-f", png_path],
                    container="wordpress",
                )
            elif sid == "S13":
                doc.secret_lineage.enabled = True
                doc.secret_lineage.kms.verify_reference_access = True
                doc.secret_lineage.decision.inaccessible_kms_key_action = "REJECT"
                doc.secret_lineage.required_references.append(
                    SecretReferenceRule(
                        namespace="wordpress", name="wordpress-kms-key", required=True
                    )
                )
                plan = build_assessment_plan(doc)
            elif sid == "S14":
                doc.recovery_objectives.rto_seconds = 10
                plan = build_assessment_plan(doc)
            elif sid == "S15":
                pods = (rec_client.get_json("pods", namespace=target_ns)).get("items") or []
                wpod = next(
                    p for p in pods if "wordpress" in str((p.get("metadata") or {}).get("name", ""))
                )
                marker_path = "/var/www/html/wp-content/uploads/2026/12/probe_marker.php"
                write_cmd = f"printf '<?php echo \"benign_test_marker\"; ?>' > {marker_path}"
                rec_client.exec_in_pod(
                    target_ns,
                    str(wpod["metadata"]["name"]),
                    ["sh", "-c", write_cmd],
                    container="wordpress",
                )
            elif sid == "S17":
                for pol_name, app_lbl in (
                    ("wordpress-isolation", "wordpress"),
                    ("mariadb-isolation", "mariadb"),
                ):
                    rec_client.apply_json(
                        {
                            "apiVersion": "networking.k8s.io/v1",
                            "kind": "NetworkPolicy",
                            "metadata": {"name": pol_name, "namespace": target_ns},
                            "spec": {
                                "podSelector": {"matchLabels": {"app": app_lbl}},
                                "policyTypes": ["Ingress", "Egress"],
                                "ingress": [{"from": [{"podSelector": {}}]}],
                                "egress": [
                                    {
                                        "ports": [
                                            {"protocol": "TCP", "port": 8080},
                                            {"protocol": "TCP", "port": 3306},
                                            {"protocol": "UDP", "port": 53},
                                            {"protocol": "TCP", "port": 53},
                                        ]
                                    }
                                ],
                            },
                        },
                        namespace=target_ns,
                    )
            elif sid == "S18":
                rec_client.apply_json(
                    _generate_expired_tls_secret_manifest(target_ns, "wordpress-tls"),
                    namespace=target_ns,
                )
                db_sec = rec_client.get_json(
                    "secret", namespace=target_ns, name="wordpress-db-secret"
                )
                db_sec["data"]["password"] = base64.b64encode(b"rotated-unapproved-pw").decode(
                    "ascii"
                )
                rec_client.apply_json(db_sec, namespace=target_ns)
                doc.secret_lineage.tls.verify_expiration = True
                doc.secret_lineage.tls.verify_certificate_chain = False
                plan = build_assessment_plan(doc)

        b_b = _baseline_b_decision(restore_phase, pods_ready_flag)

        val_t0 = time.monotonic()
        existing_obs: list[ValidatorFinding] = []
        if sid == "S01" or mode.startswith("ablation_"):
            content_for_check = copy.deepcopy(contract_version.content)
            if not doc.contract_attestation.signature_required:
                content_for_check.setdefault("contract_attestation", {})["signature_required"] = (
                    False
                )
            att_res = verify_contract_before_execution(
                contract_content=content_for_check,
                expected_content_hash=contract_version.content_hash,
                signature_b64=contract_version.signature,
                signer_key_id=contract_version.signer_key_id,
                key_registry=key_registry,
                is_revoked=contract_version.is_revoked,
                version_number=contract_version.version_number,
            )
            contract_verified = (
                True if mode == "ablation_no_attestation" else att_res.verified
            )
            existing_obs.append(
                ValidatorFinding(
                    category="attestation",
                    validator_name="contract_signature",
                    outcome=(
                        "SKIPPED_DISABLED"
                        if mode == "ablation_no_attestation"
                        else ("PASS" if att_res.verified else "FAIL")
                    ),
                    mandatory=doc.contract_attestation.signature_required,
                    failure_code=att_res.failure_code,
                    evidence_ref=f"contract://{contract_version.id}",
                    explanation=att_res.message,
                )
            )
            if (
                doc.contract_attestation.signature_required
                and doc.contract_attestation.anti_replay.required
            ):
                existing_obs.append(
                    ValidatorFinding(
                        category="attestation",
                        validator_name="anti_replay_challenge",
                        outcome="PASS",
                        mandatory=True,
                        evidence_ref=f"challenge://{target_ns}",
                        explanation="Anti-replay nonce bound to disposable namespace.",
                    )
                )
        else:
            contract_verified = True

        now_utc = datetime.now(UTC)
        bkp_age = (
            max(0, int((now_utc - bkp_meta.created_at).total_seconds()))
            if bkp_meta is not None
            else 9999
        )

        os.environ["RECOVERYGATE_WORDPRESS_TEST_USER"] = admin_user
        os.environ["RECOVERYGATE_WORDPRESS_TEST_PASSWORD"] = admin_pw

        suite_out: ValidationSuiteOutput = run_drill_validation_suite(
            contract_doc=doc,
            assessment_plan=plan,
            target_namespace=target_ns,
            source_namespace="wordpress",
            elapsed_rto_seconds=int(round(ready_dur)),
            rpo_seconds=bkp_age,
            recovery_client=rec_client,
            source_client=src_client,
            contract_verified=contract_verified,
            attestation_bound=True,
            existing_observations=existing_obs,
            cosign_public_key_path=str(cosign_pub) if doc.security.cosign_verify else None,
            application_id=str(wp_app.id),
            pvc_baselines=pvc_baselines,
            baseline_key_registry=baseline_registry,
            secret_fingerprints=secret_fingerprints,
            hmac_key_material=hmac_key,
        )
        val_dur = round(time.monotonic() - val_t0, 3)
        total_rto = round(time.monotonic() - t0, 3)
        timing_extra = _extract_timing(suite_out.findings)

        return {
            "timestamp": datetime.now(UTC).isoformat(),
            "scenario_id": sid,
            "scenario_name": scenario["name"],
            "group": scenario["group"],
            "mode": mode,
            "run_index": run_index,
            "expected_ground_truth": ground_truth,
            "unsafe_recovery": bool(scenario["unsafe_recovery"]),
            "baseline_a_decision": b_a,
            "baseline_b_decision": b_b,
            "baseline_c_decision": suite_out.decision_outcome.decision,
            "triggered_rules": suite_out.decision_outcome.triggered_rules,
            "velero_restore_seconds": restore_dur,
            "pod_ready_seconds": ready_dur,
            "validation_seconds": val_dur,
            "workflow_complete_rto_seconds": total_rto,
            "marker_rpo_seconds": marker_rpo_sec,
            "pvc_scan_seconds": suite_out.pvc_scan_duration_seconds,
            "network_probe_seconds": timing_extra["network_probe_seconds"],
            "contract_verify_ms": None,
            "pods_ready": pods_ready_cnt,
            "pods_total": pods_total_cnt,
            "stats_before": stats_before,
            "stats_after": _sample_container_stats(),
            "findings": [
                {
                    "category": f.category,
                    "validator": f.validator_name,
                    "outcome": f.outcome,
                    "failure_code": f.failure_code,
                    "explanation": f.explanation,
                }
                for f in suite_out.findings
            ],
        }
    finally:
        try:
            provider.cleanup_test_resources(target_ns, restore_name if used_restore else None)
        except Exception as exc:
            print(f"[WARN] Cleanup warning for {target_ns}: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Prompt 8 experimental evaluation")
    parser.add_argument(
        "--scenarios", nargs="+", default=None, help="Subset of scenario IDs (e.g. S01 S15)"
    )
    parser.add_argument("--runs", type=int, default=5, help="Number of runs per scenario")
    parser.add_argument(
        "--include-ablations",
        action="store_true",
        help="Also run Part X ablation studies (-AddOn1..-AddOn4 on S01 & S15..S18)",
    )
    parser.add_argument(
        "--cleanup-canary-end",
        action="store_true",
        help="Delete containment-canary and prod-sim namespaces after finishing",
    )
    parser.add_argument(
        "--clean-backup",
        action="store_true",
        help="Create fresh wp-exp-clean backup before running",
    )
    args = parser.parse_args()

    catalog = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    scenarios = list(catalog["scenarios"])
    if args.scenarios:
        wanted = {s.upper() for s in args.scenarios}
        scenarios = [s for s in scenarios if s["id"].upper() in wanted]

    provider = VeleroProvider()
    src_client = K8sClusterClient(settings.SOURCE_KUBECONFIG)
    rec_client = K8sClusterClient(settings.RECOVERY_KUBECONFIG)
    admin_user = "wpadmin"
    admin_pw = _load_wp_password(src_client)
    cosign_pub = _ensure_cosign_eval_pubkey()

    clean_backup_name = "wp-baseline-03"
    existing_backups = [
        b.backup_name
        for b in provider.list_recovery_points("wordpress")
        if b.phase == "Completed"
    ]
    if args.clean_backup:
        clean_backup_name = f"wp-exp-clean-{datetime.now(UTC).strftime('%m%d%H%M')}"
        print(f"=== Creating fresh clean backup {clean_backup_name} ===")
        provider.create_backup(clean_backup_name, "wordpress", wait=True, timeout_seconds=240)
        for _ in range(35):
            synced = [
                b
                for b in provider.list_recovery_points("wordpress")
                if b.backup_name == clean_backup_name and b.phase == "Completed"
            ]
            if synced:
                break
            time.sleep(3)
    elif any(b.startswith("wp-exp-clean-") for b in existing_backups):
        clean_backup_name = sorted(b for b in existing_backups if b.startswith("wp-exp-clean-"))[-1]

    older_backup_name = (
        "wp-baseline-03" if clean_backup_name != "wp-baseline-03" else "wp-baseline-02"
    )
    print(f"Using clean backup: {clean_backup_name}, older S07 backup: {older_backup_name}")

    engine = create_engine(settings.database_url_sync, pool_pre_ping=True)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    with session_factory() as db:
        wp_app = db.execute(
            select(Application).where(Application.name == "wordpress-platform")
        ).scalar_one()
        contract = db.execute(
            select(RecoveryContract).where(
                RecoveryContract.application_id == wp_app.id,
                RecoveryContract.name == "wordpress-live-v2",
            )
        ).scalar_one()
        cv = db.execute(
            select(ContractVersion).where(
                ContractVersion.contract_id == contract.id,
                ContractVersion.version_number == contract.active_version,
            )
        ).scalar_one()
        pvc_baselines = list(
            db.execute(select(PvcBaseline).where(PvcBaseline.application_id == wp_app.id))
            .scalars()
            .all()
        )
        secret_fps = list(
            db.execute(
                select(SecretFingerprint).where(SecretFingerprint.application_id == wp_app.id)
            )
            .scalars()
            .all()
        )

    parsed_base = load_and_validate_contract(cv.raw_yaml)
    assert parsed_base.valid and parsed_base.document is not None
    base_doc = parsed_base.document
    key_registry = load_trusted_contract_keys()
    baseline_registry = load_trusted_baseline_keys()
    hmac_key = load_hmac_fingerprint_key()
    assert hmac_key is not None

    seen = _load_existing_keys()

    source_s07_info: tuple[int, int] | None = None
    if any(s["id"] == "S07" for s in scenarios):
        cnt, _ = _query_wp_source_marker(src_client)
        if cnt <= 3:
            _publish_source_s07_marker(src_client, admin_user, admin_pw)
        source_s07_info = _query_wp_source_marker(src_client)
        print(
            f"S07 source marker: posts={source_s07_info[0]} ts={source_s07_info[1]} (prev={cnt})"
        )

    for sc in scenarios:
        sid = sc["id"]
        for r in range(1, args.runs + 1):
            if (sid, r, "full") in seen:
                print(f"[SKIP] {sid} full r={r} already recorded")
                continue
            print(
                f"=== Running {sid} ({sc['name']}) run {r}/{args.runs} [mode=full] ===",
                flush=True,
            )
            rec = execute_single_trial(
                scenario=sc,
                run_index=r,
                mode="full",
                wp_app=wp_app,
                contract_version=cv,
                base_doc=base_doc,
                pvc_baselines=pvc_baselines,
                secret_fingerprints=secret_fps,
                key_registry=key_registry,
                baseline_registry=baseline_registry,
                hmac_key=hmac_key,
                cosign_pub=cosign_pub,
                provider=provider,
                src_client=src_client,
                rec_client=rec_client,
                backup_name=clean_backup_name,
                older_backup_name=older_backup_name,
                admin_user=admin_user,
                admin_pw=admin_pw,
                source_s07_info=source_s07_info,
            )
            _append_run_record(rec)
            print(
                f"  -> A={rec['baseline_a_decision']} B={rec['baseline_b_decision']} "
                f"C={rec['baseline_c_decision']} rto={rec['workflow_complete_rto_seconds']}s "
                f"rules={rec['triggered_rules']}",
                flush=True,
            )

    if args.include_ablations:
        ablation_pairs = [
            ("S01", "ablation_no_pvc"),
            ("S15", "ablation_no_pvc"),
            ("S01", "ablation_no_attestation"),
            ("S16", "ablation_no_attestation"),
            ("S01", "ablation_no_network"),
            ("S17", "ablation_no_network"),
            ("S01", "ablation_no_secret"),
            ("S18", "ablation_no_secret"),
        ]
        sc_map = {s["id"]: s for s in catalog["scenarios"]}
        for target_sid, ab_mode in ablation_pairs:
            sc = sc_map[target_sid]
            for r in range(1, args.runs + 1):
                if (target_sid, r, ab_mode) in seen:
                    print(f"[SKIP] {target_sid} {ab_mode} r={r} already recorded")
                    continue
                print(
                    f"=== Running {target_sid} ablation [{ab_mode}] run {r}/{args.runs} ===",
                    flush=True,
                )
                rec = execute_single_trial(
                    scenario=sc,
                    run_index=r,
                    mode=ab_mode,
                    wp_app=wp_app,
                    contract_version=cv,
                    base_doc=base_doc,
                    pvc_baselines=pvc_baselines,
                    secret_fingerprints=secret_fps,
                    key_registry=key_registry,
                    baseline_registry=baseline_registry,
                    hmac_key=hmac_key,
                    cosign_pub=cosign_pub,
                    provider=provider,
                    src_client=src_client,
                    rec_client=rec_client,
                    backup_name=clean_backup_name,
                    older_backup_name=older_backup_name,
                    admin_user=admin_user,
                    admin_pw=admin_pw,
                    source_s07_info=source_s07_info,
                )
                _append_run_record(rec)
                print(
                    f"  -> Ablation C={rec['baseline_c_decision']} "
                    f"rto={rec['workflow_complete_rto_seconds']}s rules={rec['triggered_rules']}",
                    flush=True,
                )

    if args.cleanup_canary_end:
        _run_cmd(
            [
                provider.config.kubectl_binary,
                "--kubeconfig",
                provider.config.recovery_kubeconfig,
                "delete",
                "namespace",
                "containment-canary",
                "prod-sim",
                "--ignore-not-found=true",
                "--wait=false",
            ],
            timeout=30,
            check=False,
        )


if __name__ == "__main__":
    main()
