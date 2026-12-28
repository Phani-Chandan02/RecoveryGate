"""Unit tests for Add-On 1 PVC Merkle Forensics & Dwell-Time Inspection."""
from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.contracts.contract_attestation import PublicKeyRegistry
from app.contracts.contract_engine import load_and_validate_contract
from app.contracts.schemas import RecoveryContractDocument
from app.models.security import PvcBaseline
from app.security.pvc_forensics import (
    ELF_PREFIX,
    ENTRY_PREFIX,
    FIELD_SEP,
    HASH_PREFIX,
    LINK_PREFIX,
    STAT_PREFIX,
    FileManifestEntry,
    PvcInspectionError,
    PvcSnapshotResult,
    build_baseline_manifest_payload,
    build_forensic_inspection_job_manifest,
    compute_merkle_tree,
    inspect_pvc_readonly,
    normalize_relative_path,
    parse_posix_traversal_output,
    sign_baseline_manifest,
    validate_pvc_forensics,
    verify_job_manifest_security,
)
from app.validation.base import K8sClusterClient


def _gen_ed25519_pair() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    return (
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


def _sha_hex(text: str) -> str:
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def _make_contract(
    *,
    enabled: bool = True,
    verify_git_hooks: bool = True,
    forbid_php: bool = True,
    forbid_sh: bool = True,
    pvc_names: list[str] | None = None,
) -> RecoveryContractDocument:
    pvcs = pvc_names if pvc_names is not None else ["gitea-data"]
    pvc_yaml = "\n".join(f'    - "{name}"' for name in pvcs) if pvcs else "[]"
    storage_block = f"  required:\n{pvc_yaml}" if pvcs else "  required: []"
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
storage:
{storage_block}
pvc_forensics:
  enabled: {"true" if enabled else "false"}
  baseline:
    required: true
    policy_id: "gitea-data-v1"
    signed_manifest_required: true
  inspection:
    read_only_mount_required: true
    isolated_job_required: true
    scan_file_hashes: true
    scan_permissions: true
    scan_ownership: true
    detect_symlinks: true
  artifact_rules:
    forbid_unapproved_executables: true
    verify_git_hooks_integrity: {"true" if verify_git_hooks else "false"}
    forbid_php_in_uploads: {"true" if forbid_php else "false"}
    forbid_shell_scripts_in_uploads: {"true" if forbid_sh else "false"}
    excluded_paths:
      - ".velero/**"
  decision:
    unknown_baseline_action: "MANUAL_REVIEW"
    invalid_baseline_action: "REJECT"
    modified_critical_file_action: "REJECT"
"""
    parsed = load_and_validate_contract(raw)
    assert parsed.valid and parsed.document is not None
    return parsed.document


def _approved_baseline(
    *,
    entries: list[FileManifestEntry],
    priv_pem: bytes,
    pvc_name: str = "gitea-data",
    policy_id: str = "gitea-data-v1",
    excluded_paths: list[str] | None = None,
    key_id: str = "recoverygate-pvc-baseline-v1",
) -> PvcBaseline:
    app_id = uuid.uuid4()
    exclusions = excluded_paths or [".velero/**"]
    payload, merkle_root, manifest_hash = build_baseline_manifest_payload(
        application_id=str(app_id),
        policy_id=policy_id,
        pvc_name=pvc_name,
        version=1,
        excluded_paths=exclusions,
        entries=entries,
    )
    sig = sign_baseline_manifest(payload, priv_pem)
    return PvcBaseline(
        id=uuid.uuid4(),
        application_id=app_id,
        policy_id=policy_id,
        pvc_name=pvc_name,
        version=1,
        merkle_root=merkle_root,
        manifest_hash=manifest_hash,
        signature=sig,
        signer_key_id=key_id,
        approval_status="approved",
        excluded_paths=list(payload["excluded_paths"]),
        file_tree_metadata={
            "canonicalization": payload["canonicalization"],
            "entry_count": len(payload["entries"]),
            "entries": payload["entries"],
        },
        approved_at=datetime.now(UTC),
    )


def test_path_normalization_and_merkle_tree_determinism() -> None:
    assert normalize_relative_path("./git/repos/demo.git/HEAD") == "git/repos/demo.git/HEAD"
    with pytest.raises(ValueError):
        normalize_relative_path("../../etc/shadow")

    e1 = FileManifestEntry(
        path="./b.txt",
        file_type="file",
        size=10,
        mode="644",
        uid=1000,
        gid=1000,
        sha256=_sha_hex("b"),
    )
    e2 = FileManifestEntry(
        path="a/sub", file_type="dir", size=4096, mode="0755", uid=1000, gid=1000
    )
    e3 = FileManifestEntry(
        path=".velero/restore.json",
        file_type="file",
        size=12,
        mode="0644",
        uid=0,
        gid=0,
        sha256=_sha_hex("meta"),
    )
    root_a, ordered_a = compute_merkle_tree([e1, e2, e3], excluded_paths=[".velero/**"])
    root_b, ordered_b = compute_merkle_tree([e2, e1], excluded_paths=[".velero/**"])
    assert root_a == root_b
    assert len(ordered_a) == 2
    assert [x.path for x in ordered_a] == ["a/sub", "b.txt"]
    assert ordered_b == ordered_a

    # Single permission bit change flips Merkle root
    e1_chmod = FileManifestEntry(
        path="b.txt",
        file_type="file",
        size=10,
        mode="0755",
        uid=1000,
        gid=1000,
        sha256=_sha_hex("b"),
    )
    root_chmod, _ = compute_merkle_tree([e1_chmod, e2])
    assert root_chmod != root_a

    empty_root, empty_list = compute_merkle_tree([])
    assert empty_root.startswith("sha256:") and empty_list == []


def test_posix_output_parser_and_job_manifest_security(tmp_path: Path) -> None:
    lines = [
        "noise log line ignored",
        FIELD_SEP.join([ENTRY_PREFIX, "D", "755 1000 1000 4096", "", "", "git/hooks"]),
        FIELD_SEP.join(
            [ENTRY_PREFIX, "F", "755 1000 1000 20", "a" * 64, "7f454c46", "uploads/shell.bin"]
        ),
        FIELD_SEP.join(
            [ENTRY_PREFIX, "L", "777 1000 1000 9", "/etc/passwd", "", "uploads/link"]
        ),
        FIELD_SEP.join(
            [ENTRY_PREFIX, "F", "644 0 0 12", "b" * 64, "7b22", ".velero/meta.json"]
        ),
    ]
    parsed = parse_posix_traversal_output("\n".join(lines), excluded_paths=[".velero/**"])
    assert [e.path for e in parsed] == ["git/hooks", "uploads/link", "uploads/shell.bin"]
    assert parsed[1].file_type == "symlink" and parsed[1].symlink_target == "/etc/passwd"
    assert parsed[2].is_elf is True and parsed[2].sha256 == f"sha256:{'a' * 64}"

    batched_lines = [
        FIELD_SEP.join([STAT_PREFIX, "755 33 33 4096", "directory", "/inspect/wp-html/uploads"]),
        FIELD_SEP.join([STAT_PREFIX, "755 33 33 20", "regular file", "/inspect/wp-html/bin.elf"]),
        FIELD_SEP.join([STAT_PREFIX, "777 0 0 9", "symbolic link", "/inspect/wp-html/lnk"]),
        FIELD_SEP.join([HASH_PREFIX, f"{'c' * 64}  /inspect/wp-html/bin.elf"]),
        FIELD_SEP.join([ELF_PREFIX, "/inspect/wp-html/bin.elf"]),
        FIELD_SEP.join([LINK_PREFIX, "/etc/hosts", "/inspect/wp-html/lnk"]),
    ]
    parsed_batched = parse_posix_traversal_output("\n".join(batched_lines), excluded_paths=[])
    assert [e.path for e in parsed_batched] == [
        "wp-html/bin.elf",
        "wp-html/lnk",
        "wp-html/uploads",
    ]
    assert parsed_batched[0].is_elf is True
    assert parsed_batched[0].sha256 == f"sha256:{'c' * 64}"
    assert parsed_batched[1].file_type == "symlink" and parsed_batched[1].symlink_target == (
        "/etc/hosts"
    )

    job = build_forensic_inspection_job_manifest(
        namespace="recovery-drill-1",
        job_name="rg-pvc-forensics-1",
        service_account_name="rg-pvc-forensics-sa-1",
        pvc_name="gitea-data",
        run_as_user=1000,
    )
    assert verify_job_manifest_security(job) is True

    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    client = K8sClusterClient(str(kc))

    # Safety guards must refuse scanning source namespace or kube-system
    with pytest.raises(PvcInspectionError):
        inspect_pvc_readonly(client, "gitea", "gitea-data", [], source_namespace="gitea")
    with pytest.raises(PvcInspectionError):
        inspect_pvc_readonly(client, "kube-system", "gitea-data", [])


def test_pvc_forensics_clean_match_disabled_missing_and_invalid_signature(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    client = K8sClusterClient(str(kc))
    priv, pub = _gen_ed25519_pair()
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-pvc-baseline-v1", pub)

    base_entries = [
        FileManifestEntry(
            path="conf/app.ini",
            file_type="file",
            size=100,
            mode="0644",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("app-ini"),
        ),
        FileManifestEntry(
            path="repos/org/demo.git/hooks/pre-receive",
            file_type="file",
            size=32,
            mode="0755",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("clean-hook"),
        ),
    ]
    baseline = _approved_baseline(entries=base_entries, priv_pem=priv)

    def clean_inspector(
        _client: K8sClusterClient, ns: str, pvc: str, excl: list[str], _t: int
    ) -> PvcSnapshotResult:
        root, ordered = compute_merkle_tree(base_entries, excluded_paths=excl)
        return PvcSnapshotResult(
            pvc_name=pvc,
            namespace=ns,
            entries=ordered,
            excluded_paths=excl,
            merkle_root=root,
            scan_duration_seconds=1.25,
        )

    # 1. Disabled -> SKIPPED_DISABLED
    disabled_doc = _make_contract(enabled=False)
    res_dis, _ = validate_pvc_forensics(
        client,
        application_id=str(baseline.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=disabled_doc,
    )
    assert res_dis.outcome == "SKIPPED_DISABLED"

    # 2. Clean baseline match -> PASS with malware disclaimer
    doc = _make_contract(enabled=True)
    res_pass, secs = validate_pvc_forensics(
        client,
        application_id=str(baseline.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        baselines=[baseline],
        key_registry=registry,
        inspector=clean_inspector,
    )
    assert res_pass.outcome == "PASS"
    assert secs == 1.25
    assert "malware-free" in str(res_pass.findings.get("honesty_note", "")).lower()

    # 3. Missing baseline -> UNKNOWN (BASELINE_MISSING), never PASS/ACCEPT
    res_missing, _ = validate_pvc_forensics(
        client,
        application_id=str(baseline.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        baselines=[],
        key_registry=registry,
        inspector=clean_inspector,
    )
    assert res_missing.outcome == "UNKNOWN"
    assert res_missing.failure_code == "BASELINE_MISSING"

    # 4. Unavailable verification key -> UNKNOWN (BASELINE_PUBLIC_KEY_UNAVAILABLE)
    res_nokey, _ = validate_pvc_forensics(
        client,
        application_id=str(baseline.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        baselines=[baseline],
        key_registry=PublicKeyRegistry(),
        inspector=clean_inspector,
    )
    assert res_nokey.outcome == "UNKNOWN"
    assert res_nokey.failure_code == "BASELINE_PUBLIC_KEY_UNAVAILABLE"

    # 5. Tampered baseline signature -> FAIL (BASELINE_SIGNATURE_INVALID)
    tampered = _approved_baseline(entries=base_entries, priv_pem=priv)
    tampered.signature = "AAAA" + (tampered.signature or "")[4:]
    res_badsig, _ = validate_pvc_forensics(
        client,
        application_id=str(tampered.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        baselines=[tampered],
        key_registry=registry,
        inspector=clean_inspector,
    )
    assert res_badsig.outcome == "FAIL"
    assert res_badsig.failure_code == "BASELINE_SIGNATURE_INVALID"


def test_pvc_forensics_detects_all_attack_and_divergence_categories(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    client = K8sClusterClient(str(kc))
    priv, pub = _gen_ed25519_pair()
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-pvc-baseline-v1", pub)

    base_entries = [
        FileManifestEntry(
            path="conf/app.ini",
            file_type="file",
            size=100,
            mode="0644",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("app-ini"),
        ),
        FileManifestEntry(
            path="repos/org/demo.git/hooks/pre-receive",
            file_type="file",
            size=32,
            mode="0755",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("clean-hook"),
        ),
        FileManifestEntry(
            path="avatars/old.png",
            file_type="file",
            size=50,
            mode="0644",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("png"),
        ),
        FileManifestEntry(
            path="links/current",
            file_type="symlink",
            size=4,
            mode="0777",
            uid=1000,
            gid=1000,
            symlink_target="v1",
        ),
    ]
    baseline = _approved_baseline(entries=base_entries, priv_pem=priv)

    attacked_entries = [
        # CONTENT_MODIFIED + PERMISSION_CHANGED + OWNERSHIP_CHANGED
        FileManifestEntry(
            path="conf/app.ini",
            file_type="file",
            size=105,
            mode="0755",
            uid=0,
            gid=0,
            sha256=_sha_hex("tampered-ini"),
        ),
        # GIT_HOOK_MODIFIED (Scenario 15)
        FileManifestEntry(
            path="repos/org/demo.git/hooks/pre-receive",
            file_type="file",
            size=60,
            mode="0755",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("evil-hook"),
        ),
        # FORBIDDEN_ARTIFACT_FOUND (PHP web shell in uploads)
        FileManifestEntry(
            path="wp-content/uploads/webshell.php",
            file_type="file",
            size=120,
            mode="0644",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("<?php system($_GET['c']); ?>"),
        ),
        # EXECUTABLE_ADDED (ELF binary)
        FileManifestEntry(
            path="uploads/dropper",
            file_type="file",
            size=2048,
            mode="0755",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("elf-payload"),
            is_elf=True,
        ),
        # ADDED_FILE (plain unexpected non-exec file)
        FileManifestEntry(
            path="notes/readme.txt",
            file_type="file",
            size=12,
            mode="0644",
            uid=1000,
            gid=1000,
            sha256=_sha_hex("note"),
        ),
        # SYMLINK_CHANGED
        FileManifestEntry(
            path="links/current",
            file_type="symlink",
            size=11,
            mode="0777",
            uid=1000,
            gid=1000,
            symlink_target="/etc/shadow",
        ),
        # avatars/old.png omitted -> DELETED_FILE
    ]

    def attacked_inspector(
        _client: K8sClusterClient, ns: str, pvc: str, excl: list[str], _t: int
    ) -> PvcSnapshotResult:
        root, ordered = compute_merkle_tree(attacked_entries, excluded_paths=excl)
        return PvcSnapshotResult(
            pvc_name=pvc,
            namespace=ns,
            entries=ordered,
            excluded_paths=excl,
            merkle_root=root,
            scan_duration_seconds=2.0,
        )

    doc = _make_contract(enabled=True)
    res, _ = validate_pvc_forensics(
        client,
        application_id=str(baseline.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        baselines=[baseline],
        key_registry=registry,
        inspector=attacked_inspector,
    )
    assert res.outcome == "FAIL"
    cats = {d["category"] for d in res.findings["diff_summary"]}
    expected_cats = {
        "CONTENT_MODIFIED",
        "PERMISSION_CHANGED",
        "OWNERSHIP_CHANGED",
        "GIT_HOOK_MODIFIED",
        "FORBIDDEN_ARTIFACT_FOUND",
        "EXECUTABLE_ADDED",
        "ADDED_FILE",
        "DELETED_FILE",
        "SYMLINK_CHANGED",
    }
    assert expected_cats.issubset(cats), f"Missing categories: {expected_cats - cats}"


def test_pvc_forensics_inspector_crash_returns_error(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    client = K8sClusterClient(str(kc))
    priv, pub = _gen_ed25519_pair()
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-pvc-baseline-v1", pub)
    baseline = _approved_baseline(entries=[], priv_pem=priv)
    doc = _make_contract(enabled=True)

    def crashing_inspector(
        _client: K8sClusterClient, _ns: str, _pvc: str, _excl: list[str], _t: int
    ) -> PvcSnapshotResult:
        raise PvcInspectionError("Pod evicted during scan")

    res, _ = validate_pvc_forensics(
        client,
        application_id=str(baseline.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        baselines=[baseline],
        key_registry=registry,
        inspector=crashing_inspector,
    )
    assert res.outcome == "ERROR"
    assert res.failure_code == "PVC_FORENSIC_INSPECTION_ERROR"


def test_inspect_pvc_readonly_executes_cleanroom_job_and_cleans_up(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    applied: list[str] = []
    deleted: list[tuple[str, str]] = []
    stdout_logs = "\n".join(
        [
            FIELD_SEP.join(
                [ENTRY_PREFIX, "F", "644 1000 1000 14", "c" * 64, "6865", "conf/app.ini"]
            )
        ]
    )

    def runner(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps(
                    {
                        "items": [
                            {
                                "spec": {
                                    "nodeName": "recoverygate-recovery-worker",
                                    "securityContext": {"fsGroup": 1000},
                                    "volumes": [
                                        {
                                            "name": "data",
                                            "persistentVolumeClaim": {"claimName": "gitea-data"},
                                        }
                                    ],
                                    "containers": [
                                        {
                                            "name": "gitea",
                                            "image": "docker.gitea.com/gitea:1.27.0-rootless",
                                            "securityContext": {"runAsUser": 1000},
                                        }
                                    ],
                                }
                            }
                        ]
                    }
                ),
                "",
            )
        if "apply" in cmd:
            assert stdin_text is not None
            manifest = json.loads(stdin_text)
            applied.append(str(manifest["kind"]))
            return subprocess.CompletedProcess(cmd, 0, json.dumps(manifest), "")
        if "wait" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "condition met", "")
        if "logs" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout_logs, "")
        if "delete" in cmd:
            idx = cmd.index("delete")
            deleted.append((cmd[idx + 1], cmd[idx + 2]))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected command")

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=runner)
    snap = inspect_pvc_readonly(
        client,
        "recovery-drill-1",
        "gitea-data",
        [],
        source_namespace="gitea",
    )
    assert applied == ["ServiceAccount", "Job"]
    assert {res for res, _ in deleted} == {"job", "serviceaccount"}
    assert len(snap.entries) == 1
    assert snap.entries[0].path == "conf/app.ini"
    assert snap.read_only_verified is True


def test_validate_pvc_forensics_missing_or_unbound_pvc_fails_fast(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    priv, pub = _gen_ed25519_pair()
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-pvc-baseline-v1", pub)
    baseline = _approved_baseline(entries=[], priv_pem=priv)
    doc = _make_contract(enabled=True)

    apply_calls = 0

    def runner(
        cmd: list[str], _stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        nonlocal apply_calls
        if "apply" in cmd:
            apply_calls += 1
        return subprocess.CompletedProcess(
            cmd, 1, "", 'persistentvolumeclaims "gitea-data" not found'
        )

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=runner)
    res, _ = validate_pvc_forensics(
        client,
        application_id=str(baseline.application_id),
        target_namespace="recovery-drill-1",
        source_namespace="gitea",
        contract=doc,
        baselines=[baseline],
        key_registry=registry,
    )
    assert res.outcome == "ERROR"
    assert res.failure_code == "PVC_FORENSIC_INSPECTION_ERROR"
    assert apply_calls == 0
