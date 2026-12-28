"""Cleanroom PVC Persistence and Dwell-Time Forensics (Add-On 1).

Implements deterministic filesystem normalization, SHA-256 + binary Merkle tree
baseline generation, detached Ed25519 manifest verification, read-only unprivileged
Kubernetes inspection Jobs, and contract-driven forbidden-artifact detection.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import posixpath
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature

from app.contracts.contract_attestation import (
    PublicKeyRegistry,
    compute_content_hash,
    sign_canonical_bytes,
)
from app.contracts.schemas import PolicyAction, RecoveryContractDocument
from app.models.security import PvcBaseline
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

PVC_MANIFEST_CANONICALIZATION = "recoverygate-pvc-manifest-v1"
DEFAULT_INSPECTOR_IMAGE = "docker.gitea.com/gitea:1.27.0-rootless"
ENTRY_PREFIX = "__RG_ENTRY__"
STAT_PREFIX = "__RG_S__"
HASH_PREFIX = "__RG_H__"
ELF_PREFIX = "__RG_E__"
LINK_PREFIX = "__RG_L__"
FIELD_SEP = "\x1f"
FORBIDDEN_SCAN_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease", "velero"})
UPLOAD_DIR_MARKERS = ("wp-content/uploads/", "/uploads/", "uploads/", "upload/")
PHP_EXTENSIONS = frozenset({".php", ".phtml", ".phar", ".php5", ".php7", ".php8"})
SHELL_EXTENSIONS = frozenset({".sh", ".bash", ".ash", ".zsh", ".ksh"})
GIT_HOOK_RE = re.compile(r"(?:^|/)[^/]*\.git/hooks/([^/]+)$")
SENSITIVE_PATH_MARKERS = (".ssh/", ".git/hooks/", "authorized_keys", "/etc/", "bin/", "sbin/")

FindingSeverity = Literal["critical", "high", "medium", "low", "info"]
EntryType = Literal["file", "dir", "symlink", "other"]

POSIX_TRAVERSAL_SCRIPT = (
    'set -eu; ROOT="/inspect"; '
    "if [ ! -d \"$ROOT\" ]; then echo 'missing /inspect' >&2; exit 2; fi; "
    "SEP=$(printf '\\037'); "
    'find "$ROOT" -mindepth 1 -exec stat -c '
    '"__RG_S__${SEP}%a %u %g %s${SEP}%F${SEP}%n" {} + 2>/dev/null || true; '
    'find "$ROOT" -type f -exec sha256sum {} + 2>/dev/null '
    '| sed "s/^/__RG_H__${SEP}/" || true; '
    'find "$ROOT" -type f -exec awk '
    "'FNR==1{if(substr($0,1,4)==sprintf(\"%cELF\",127))"
    "printf \"__RG_E__\\037%s\\n\",FILENAME;nextfile}' {} + 2>/dev/null || true; "
    'find "$ROOT" -type l -exec sh -c '
    '\'SEP=$(printf "\\037"); for p do '
    'tgt=$(readlink "$p" 2>/dev/null || true); '
    'printf "__RG_L__%s%s%s%s\\n" "$SEP" "$tgt" "$SEP" "$p"; '
    "done' _ {} + 2>/dev/null || true"
)


class PvcInspectionError(RuntimeError):
    """Raised when cleanroom PVC forensic inspection fails or violates safety."""


@dataclass(frozen=True)
class FileManifestEntry:
    """Normalized metadata + content digest for a single PVC filesystem entry."""

    path: str
    file_type: EntryType
    size: int
    mode: str
    uid: int
    gid: int
    sha256: str | None = None
    symlink_target: str | None = None
    is_elf: bool = False
    hardlink_group: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "file_type": self.file_type,
            "size": self.size,
            "mode": self.mode,
            "uid": self.uid,
            "gid": self.gid,
            "sha256": self.sha256,
            "symlink_target": self.symlink_target,
            "is_elf": self.is_elf,
            "hardlink_group": self.hardlink_group,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FileManifestEntry:
        raw_type = str(data.get("file_type", "file"))
        type_map: dict[str, EntryType] = {
            "file": "file",
            "dir": "dir",
            "symlink": "symlink",
            "other": "other",
        }
        ftype: EntryType = type_map.get(raw_type, "other")
        return cls(
            path=normalize_relative_path(str(data["path"])),
            file_type=ftype,
            size=int(data.get("size", 0)),
            mode=str(data.get("mode", "0644")).zfill(4),
            uid=int(data.get("uid", 0)),
            gid=int(data.get("gid", 0)),
            sha256=str(data["sha256"]) if data.get("sha256") else None,
            symlink_target=str(data["symlink_target"]) if data.get("symlink_target") else None,
            is_elf=bool(data.get("is_elf", False)),
            hardlink_group=(
                str(data["hardlink_group"]) if data.get("hardlink_group") else None
            ),
        )


@dataclass(frozen=True)
class PvcSnapshotResult:
    """Captured filesystem snapshot and computed Merkle root from read-only inspection."""

    pvc_name: str
    namespace: str
    entries: list[FileManifestEntry]
    excluded_paths: list[str]
    merkle_root: str
    scan_duration_seconds: float
    inspector_pod_name: str | None = None
    read_only_verified: bool = True
    security_context_verified: bool = True


@dataclass(frozen=True)
class ForensicDiffFinding:
    """Structured filesystem divergence or suspicious artifact observation."""

    application_id: str
    pvc_id: str
    relative_path: str
    category: str
    expected_value: str | None
    observed_value: str | None
    severity: FindingSeverity
    baseline_version: int | None
    inspection_timestamp: str
    evidence_ref: str
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "application_id": self.application_id,
            "pvc_id": self.pvc_id,
            "relative_path": self.relative_path,
            "category": self.category,
            "expected_value": self.expected_value,
            "observed_value": self.observed_value,
            "severity": self.severity,
            "baseline_version": self.baseline_version,
            "inspection_timestamp": self.inspection_timestamp,
            "evidence_ref": self.evidence_ref,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class BaselineManifestVerification:
    """Independent baseline verification outcome."""

    verified: bool
    decision_override: PolicyAction | None
    failure_code: str | None
    recomputed_merkle_root: str
    recomputed_manifest_hash: str
    message: str


PvcInspectorFn = Callable[
    [K8sClusterClient, str, str, list[str], int],
    PvcSnapshotResult,
]


def normalize_relative_path(raw_path: str) -> str:
    """Normalize a relative filesystem path safely without traversal escapes."""
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    normalized = posixpath.normpath(cleaned)
    if normalized in ("", ".") or normalized == ".." or normalized.startswith("../"):
        raise ValueError(f"Unsafe or empty relative PVC path: {raw_path!r}")
    return normalized


def is_path_excluded(path: str, excluded_paths: list[str]) -> bool:
    """Check whether a normalized relative path matches any declared exclusion glob."""
    norm = path.lstrip("/")
    for pattern in excluded_paths:
        pat = pattern.strip().replace("\\", "/")
        while pat.startswith("./"):
            pat = pat[2:]
        pat = pat.lstrip("/")
        if not pat:
            continue
        dir_prefix = pat.rstrip("/*")
        if fnmatch.fnmatch(norm, pat):
            return True
        if pat.endswith("/") and (norm == dir_prefix or norm.startswith(pat)):
            return True
        if pat.endswith("/**") and (norm == dir_prefix or norm.startswith(f"{dir_prefix}/")):
            return True
        if norm == pat or norm.startswith(f"{pat}/"):
            return True
    return False


def canonical_file_record(entry: FileManifestEntry) -> bytes:
    """Serialize a normalized manifest entry into deterministic canonical UTF-8 bytes."""
    record = {
        "path": normalize_relative_path(entry.path),
        "file_type": entry.file_type,
        "size": entry.size,
        "mode": entry.mode.zfill(4),
        "uid": entry.uid,
        "gid": entry.gid,
        "sha256": entry.sha256,
        "symlink_target": entry.symlink_target,
        "hardlink_group": entry.hardlink_group,
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_merkle_tree(
    entries: list[FileManifestEntry],
    *,
    excluded_paths: list[str] | None = None,
) -> tuple[str, list[FileManifestEntry]]:
    """Compute sorted manifest entries and binary SHA-256 Merkle root (`sha256:...`)."""
    exclusions = list(excluded_paths or [])
    filtered = [
        FileManifestEntry(
            path=normalize_relative_path(e.path),
            file_type=e.file_type,
            size=e.size,
            mode=e.mode.zfill(4),
            uid=e.uid,
            gid=e.gid,
            sha256=e.sha256,
            symlink_target=e.symlink_target,
            is_elf=e.is_elf,
            hardlink_group=e.hardlink_group,
        )
        for e in entries
        if not is_path_excluded(normalize_relative_path(e.path), exclusions)
    ]
    ordered = sorted(filtered, key=lambda item: item.path)
    if not ordered:
        return f"sha256:{hashlib.sha256(b'empty').hexdigest()}", []

    level: list[bytes] = [
        hashlib.sha256(b"leaf" + canonical_file_record(entry)).digest() for entry in ordered
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"node" + left + right).digest())
        level = next_level

    return f"sha256:{level[0].hex()}", ordered


def build_baseline_manifest_payload(
    *,
    application_id: str,
    policy_id: str,
    pvc_name: str,
    version: int,
    excluded_paths: list[str],
    entries: list[FileManifestEntry],
) -> tuple[dict[str, Any], str, str]:
    """Build canonical baseline manifest dict, Merkle root, and manifest SHA-256 hash."""
    merkle_root, ordered_entries = compute_merkle_tree(entries, excluded_paths=excluded_paths)
    payload: dict[str, Any] = {
        "canonicalization": PVC_MANIFEST_CANONICALIZATION,
        "application_id": application_id,
        "policy_id": policy_id,
        "pvc_name": pvc_name,
        "version": version,
        "merkle_root": merkle_root,
        "excluded_paths": sorted(set(excluded_paths)),
        "entries": [e.to_dict() for e in ordered_entries],
    }
    manifest_hash = compute_baseline_manifest_hash(payload)
    return payload, merkle_root, manifest_hash


def canonicalize_baseline_manifest(payload: dict[str, Any]) -> bytes:
    """Serialize baseline manifest excluding signature envelope fields."""
    stripped_keys = {
        "signature",
        "signer_key_id",
        "approved_at",
        "approval_status",
        "manifest_hash",
    }
    cleaned = {k: v for k, v in payload.items() if k not in stripped_keys}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def compute_baseline_manifest_hash(payload: dict[str, Any]) -> str:
    """Return prefixed SHA-256 hash of canonical baseline manifest bytes."""
    return compute_content_hash(canonicalize_baseline_manifest(payload))


def sign_baseline_manifest(payload: dict[str, Any], private_key_pem: bytes) -> str:
    """Produce detached Ed25519 signature over canonical baseline manifest bytes."""
    return sign_canonical_bytes(canonicalize_baseline_manifest(payload), private_key_pem)


def verify_baseline_manifest_integrity(
    *,
    baseline: PvcBaseline,
    key_registry: PublicKeyRegistry,
    signed_manifest_required: bool,
    expected_contract_manifest_hash: str | None = None,
) -> BaselineManifestVerification:
    """Independently recompute Merkle root, manifest hash, and verify Ed25519 signature."""
    metadata = dict(baseline.file_tree_metadata or {})
    raw_entries = metadata.get("entries")
    if not isinstance(raw_entries, list):
        return BaselineManifestVerification(
            verified=False,
            decision_override="REJECT",
            failure_code="BASELINE_SIGNATURE_INVALID",
            recomputed_merkle_root="",
            recomputed_manifest_hash="",
            message="Baseline manifest lacks structured file entries.",
        )

    entries = [FileManifestEntry.from_dict(e) for e in raw_entries if isinstance(e, dict)]
    exclusions = [str(p) for p in (baseline.excluded_paths or [])]
    payload, recomputed_merkle, recomputed_hash = build_baseline_manifest_payload(
        application_id=str(baseline.application_id),
        policy_id=baseline.policy_id,
        pvc_name=baseline.pvc_name,
        version=baseline.version,
        excluded_paths=exclusions,
        entries=entries,
    )

    if recomputed_merkle != baseline.merkle_root or recomputed_hash != baseline.manifest_hash:
        return BaselineManifestVerification(
            verified=False,
            decision_override="REJECT",
            failure_code="BASELINE_SIGNATURE_INVALID",
            recomputed_merkle_root=recomputed_merkle,
            recomputed_manifest_hash=recomputed_hash,
            message="PVC baseline Merkle root or manifest hash mismatch against stored entries.",
        )

    if expected_contract_manifest_hash and recomputed_hash != expected_contract_manifest_hash:
        return BaselineManifestVerification(
            verified=False,
            decision_override="REJECT",
            failure_code="BASELINE_SIGNATURE_INVALID",
            recomputed_merkle_root=recomputed_merkle,
            recomputed_manifest_hash=recomputed_hash,
            message=(
                f"Baseline manifest hash {recomputed_hash} does not match contract-pinned hash "
                f"{expected_contract_manifest_hash}."
            ),
        )

    if signed_manifest_required:
        if not baseline.signature or not baseline.signer_key_id:
            return BaselineManifestVerification(
                verified=False,
                decision_override="REJECT",
                failure_code="BASELINE_SIGNATURE_INVALID",
                recomputed_merkle_root=recomputed_merkle,
                recomputed_manifest_hash=recomputed_hash,
                message="Signed PVC baseline is required, but signature metadata is missing.",
            )
        pub = key_registry.get(baseline.signer_key_id)
        if pub is None:
            return BaselineManifestVerification(
                verified=False,
                decision_override="MANUAL_REVIEW",
                failure_code="BASELINE_PUBLIC_KEY_UNAVAILABLE",
                recomputed_merkle_root=recomputed_merkle,
                recomputed_manifest_hash=recomputed_hash,
                message=(
                    f"Trusted public key '{baseline.signer_key_id}' is unavailable "
                    "to verify PVC baseline signature."
                ),
            )
        try:
            sig_bytes = base64.b64decode(baseline.signature, validate=True)
            pub.verify(sig_bytes, canonicalize_baseline_manifest(payload))
        except (ValueError, InvalidSignature):
            return BaselineManifestVerification(
                verified=False,
                decision_override="REJECT",
                failure_code="BASELINE_SIGNATURE_INVALID",
                recomputed_merkle_root=recomputed_merkle,
                recomputed_manifest_hash=recomputed_hash,
                message="PVC baseline Ed25519 signature verification failed.",
            )

    return BaselineManifestVerification(
        verified=True,
        decision_override=None,
        failure_code=None,
        recomputed_merkle_root=recomputed_merkle,
        recomputed_manifest_hash=recomputed_hash,
        message="PVC baseline Merkle tree and manifest integrity verified.",
    )


def _discover_pvc_pod_context(
    client: K8sClusterClient,
    namespace: str,
    pvc_name: str,
) -> tuple[str, int, int, str | None]:
    """Infer cached container image, non-root UID/GID, and node co-location from PVC Pods."""
    try:
        pods = (client.get_json("pods", namespace=namespace)).get("items") or []
    except K8sQueryError:
        return DEFAULT_INSPECTOR_IMAGE, 1000, 1000, None

    for pod in pods:
        spec = pod.get("spec") or {}
        volumes = spec.get("volumes") or []
        mounts_pvc = any(
            (v.get("persistentVolumeClaim") or {}).get("claimName") == pvc_name for v in volumes
        )
        if not mounts_pvc:
            continue
        containers = spec.get("containers") or []
        image = (
            str(containers[0].get("image", DEFAULT_INSPECTOR_IMAGE))
            if containers
            else DEFAULT_INSPECTOR_IMAGE
        )
        pod_sc = spec.get("securityContext") or {}
        c_sc = (containers[0].get("securityContext") or {}) if containers else {}
        uid = int(c_sc.get("runAsUser") or pod_sc.get("runAsUser") or pod_sc.get("fsGroup") or 1000)
        if uid <= 0:
            uid = 1000
        gid = int(
            c_sc.get("runAsGroup") or pod_sc.get("runAsGroup") or pod_sc.get("fsGroup") or uid
        )
        if gid <= 0:
            gid = uid
        node_name = spec.get("nodeName")
        return image, uid, gid, (str(node_name) if node_name else None)

    return DEFAULT_INSPECTOR_IMAGE, 1000, 1000, None


def build_forensic_service_account_manifest(namespace: str, sa_name: str) -> dict[str, Any]:
    """Build a dedicated least-privilege ServiceAccount with token automount disabled."""
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": sa_name,
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "recoverygate-pvc-forensics"},
        },
        "automountServiceAccountToken": False,
    }


def build_forensic_inspection_job_manifest(
    *,
    namespace: str,
    job_name: str,
    service_account_name: str,
    pvc_name: str,
    image: str = DEFAULT_INSPECTOR_IMAGE,
    run_as_user: int = 1000,
    run_as_group: int = 1000,
    node_name: str | None = None,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Build an unprivileged read-only Kubernetes Job manifest for PVC forensics."""
    if run_as_user <= 0:
        raise PvcInspectionError("Forensic Job must execute as a non-root user (runAsUser > 0).")

    pod_spec: dict[str, Any] = {
        "serviceAccountName": service_account_name,
        "automountServiceAccountToken": False,
        "restartPolicy": "Never",
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": run_as_user,
            "runAsGroup": run_as_group,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [
            {
                "name": "pvc-inspector",
                "image": image,
                "imagePullPolicy": "IfNotPresent",
                "command": ["/bin/sh", "-c", POSIX_TRAVERSAL_SCRIPT],
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": run_as_user,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                },
                "resources": {
                    "requests": {"cpu": "50m", "memory": "64Mi"},
                    "limits": {"cpu": "500m", "memory": "256Mi"},
                },
                "volumeMounts": [
                    {
                        "name": "inspected-pvc",
                        "mountPath": "/inspect",
                        "readOnly": True,
                    }
                ],
            }
        ],
        "volumes": [
            {
                "name": "inspected-pvc",
                "persistentVolumeClaim": {
                    "claimName": pvc_name,
                    "readOnly": True,
                },
            }
        ],
    }
    if node_name:
        pod_spec["nodeName"] = node_name

    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "recoverygate-pvc-forensics",
                "recoverygate.io/pvc": pvc_name,
            },
        },
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": max(30, int(timeout_seconds)),
            "ttlSecondsAfterFinished": 300,
            "template": {
                "metadata": {
                    "labels": {
                        "app.kubernetes.io/managed-by": "recoverygate-pvc-forensics",
                        "recoverygate.io/pvc": pvc_name,
                    }
                },
                "spec": pod_spec,
            },
        },
    }


def _strip_inspect_prefix(raw_path: str) -> str:
    cleaned = raw_path.strip()
    if cleaned.startswith("/inspect/"):
        cleaned = cleaned[len("/inspect/") :]
    elif cleaned == "/inspect":
        return ""
    return normalize_relative_path(cleaned) if cleaned else ""


def _map_stat_file_type(raw_type: str) -> EntryType:
    lowered = raw_type.strip().lower()
    if "directory" in lowered:
        return "dir"
    if "symbolic link" in lowered or "symlink" in lowered:
        return "symlink"
    if "regular" in lowered:
        return "file"
    return "other"


def parse_posix_traversal_output(
    raw_output: str,
    *,
    excluded_paths: list[str] | None = None,
) -> list[FileManifestEntry]:
    """Parse structured __RG_ENTRY__ or batched __RG_S__/__RG_H__/__RG_E__/__RG_L__ stdout."""
    exclusions = list(excluded_paths or [])
    legacy_entries: list[FileManifestEntry] = []
    batched_stats: dict[str, tuple[EntryType, str, int, int, int]] = {}
    batched_hashes: dict[str, str] = {}
    batched_elfs: set[str] = set()
    batched_links: dict[str, str] = {}

    for raw_line in raw_output.splitlines():
        if raw_line.startswith(ENTRY_PREFIX + FIELD_SEP):
            parts = raw_line.split(FIELD_SEP, 5)
            if len(parts) != 6:
                continue
            _, kind, stat_str, hash_or_tgt, magic, raw_rel = parts
            stat_parts = stat_str.split()
            mode = stat_parts[0].zfill(4) if len(stat_parts) >= 1 else "0000"
            uid = int(stat_parts[1]) if len(stat_parts) >= 2 and stat_parts[1].isdigit() else 0
            gid = int(stat_parts[2]) if len(stat_parts) >= 3 and stat_parts[2].isdigit() else 0
            size = int(stat_parts[3]) if len(stat_parts) >= 4 and stat_parts[3].isdigit() else 0

            rel_path = normalize_relative_path(raw_rel)
            if is_path_excluded(rel_path, exclusions):
                continue

            if kind == "F":
                file_type: EntryType = "file"
            elif kind == "D":
                file_type = "dir"
            elif kind == "L":
                file_type = "symlink"
            else:
                file_type = "other"

            is_elf = file_type == "file" and magic.lower().startswith("7f454c46")
            legacy_entries.append(
                FileManifestEntry(
                    path=rel_path,
                    file_type=file_type,
                    size=size,
                    mode=mode,
                    uid=uid,
                    gid=gid,
                    sha256=(
                        f"sha256:{hash_or_tgt}" if file_type == "file" and hash_or_tgt else None
                    ),
                    symlink_target=(hash_or_tgt if file_type == "symlink" else None),
                    is_elf=is_elf,
                )
            )
        elif raw_line.startswith(STAT_PREFIX + FIELD_SEP):
            parts = raw_line.split(FIELD_SEP, 3)
            if len(parts) != 4:
                continue
            _, stat_str, type_str, raw_path = parts
            rel_path = _strip_inspect_prefix(raw_path)
            if not rel_path or is_path_excluded(rel_path, exclusions):
                continue
            stat_parts = stat_str.split()
            mode = stat_parts[0].zfill(4) if len(stat_parts) >= 1 else "0000"
            uid = int(stat_parts[1]) if len(stat_parts) >= 2 and stat_parts[1].isdigit() else 0
            gid = int(stat_parts[2]) if len(stat_parts) >= 3 and stat_parts[2].isdigit() else 0
            size = int(stat_parts[3]) if len(stat_parts) >= 4 and stat_parts[3].isdigit() else 0
            batched_stats[rel_path] = (_map_stat_file_type(type_str), mode, uid, gid, size)
        elif raw_line.startswith(HASH_PREFIX + FIELD_SEP):
            _, rest = raw_line.split(FIELD_SEP, 1)
            # sha256sum emits "<64-hex>  /inspect/..." (or " *" in binary mode)
            if len(rest) >= 66:
                digest_hex = rest[:64].strip().lower()
                raw_path = rest[64:].lstrip(" *")
                rel_path = _strip_inspect_prefix(raw_path)
                if rel_path and len(digest_hex) == 64:
                    batched_hashes[rel_path] = f"sha256:{digest_hex}"
        elif raw_line.startswith(ELF_PREFIX + FIELD_SEP):
            _, raw_path = raw_line.split(FIELD_SEP, 1)
            rel_path = _strip_inspect_prefix(raw_path)
            if rel_path:
                batched_elfs.add(rel_path)
        elif raw_line.startswith(LINK_PREFIX + FIELD_SEP):
            parts = raw_line.split(FIELD_SEP, 2)
            if len(parts) == 3:
                rel_path = _strip_inspect_prefix(parts[2])
                if rel_path:
                    batched_links[rel_path] = parts[1]

    if batched_stats and not legacy_entries:
        merged = [
            FileManifestEntry(
                path=rel_path,
                file_type=ftype,
                size=size,
                mode=mode,
                uid=uid,
                gid=gid,
                sha256=batched_hashes.get(rel_path) if ftype == "file" else None,
                symlink_target=batched_links.get(rel_path) if ftype == "symlink" else None,
                is_elf=(ftype == "file" and rel_path in batched_elfs),
            )
            for rel_path, (ftype, mode, uid, gid, size) in batched_stats.items()
        ]
        return sorted(merged, key=lambda e: e.path)

    return sorted(legacy_entries, key=lambda e: e.path)


def verify_job_manifest_security(job_manifest: dict[str, Any]) -> bool:
    """Assert Job enforces read-only PVC mount, non-root, readOnlyRootFilesystem, and drop ALL."""
    spec = (job_manifest.get("spec") or {}).get("template", {}).get("spec") or {}
    if spec.get("automountServiceAccountToken") is not False:
        return False
    pod_sc = spec.get("securityContext") or {}
    if pod_sc.get("runAsNonRoot") is not True or int(pod_sc.get("runAsUser") or 0) <= 0:
        return False
    volumes = spec.get("volumes") or []
    if not volumes or not all(
        (v.get("persistentVolumeClaim") or {}).get("readOnly") is True for v in volumes
    ):
        return False
    containers = spec.get("containers") or []
    if not containers:
        return False
    cont = containers[0]
    csc = cont.get("securityContext") or {}
    caps_drop = {str(c).upper() for c in ((csc.get("capabilities") or {}).get("drop") or [])}
    mounts = cont.get("volumeMounts") or []
    return (
        csc.get("allowPrivilegeEscalation") is False
        and csc.get("readOnlyRootFilesystem") is True
        and "ALL" in caps_drop
        and bool(mounts)
        and all(m.get("readOnly") is True for m in mounts)
    )


def inspect_pvc_readonly(
    recovery_client: K8sClusterClient,
    namespace: str,
    pvc_name: str,
    excluded_paths: list[str],
    timeout_seconds: int = 120,
    *,
    source_namespace: str | None = None,
) -> PvcSnapshotResult:
    """Run an isolated, unprivileged read-only Kubernetes Job to inspect a restored PVC."""
    lowered_ns = namespace.lower()
    if lowered_ns in FORBIDDEN_SCAN_NAMESPACES or "prod" in lowered_ns:
        raise PvcInspectionError(
            f"Refusing to run forensic PVC scanner in restricted namespace '{namespace}'."
        )
    if source_namespace and namespace == source_namespace:
        raise PvcInspectionError(
            f"Refusing to mount source namespace PVC '{namespace}/{pvc_name}' "
            "into forensic scanner."
        )

    suffix = uuid.uuid4().hex[:8]
    sa_name = f"rg-pvc-forensics-sa-{suffix}"
    job_name = f"rg-pvc-forensics-{suffix}"

    image, run_uid, run_gid, node_name = _discover_pvc_pod_context(
        recovery_client, namespace, pvc_name
    )
    sa_manifest = build_forensic_service_account_manifest(namespace, sa_name)
    job_manifest = build_forensic_inspection_job_manifest(
        namespace=namespace,
        job_name=job_name,
        service_account_name=sa_name,
        pvc_name=pvc_name,
        image=image,
        run_as_user=run_uid,
        run_as_group=run_gid,
        node_name=node_name,
        timeout_seconds=timeout_seconds,
    )
    if not verify_job_manifest_security(job_manifest):
        raise PvcInspectionError("Generated forensic Job failed security posture verification.")

    started = time.monotonic()
    try:
        recovery_client.apply_json(sa_manifest, namespace=namespace)
        recovery_client.apply_json(job_manifest, namespace=namespace)
        recovery_client.wait_for(
            "job",
            job_name,
            condition="condition=complete",
            namespace=namespace,
            timeout_seconds=timeout_seconds,
        )
        raw_logs = recovery_client.get_logs(f"job/{job_name}", namespace=namespace)
    except K8sQueryError as exc:
        raise PvcInspectionError(f"PVC forensic Job failed on '{pvc_name}': {exc}") from exc
    finally:
        try:
            recovery_client.delete_resource(
                "job",
                job_name,
                namespace=namespace,
                ignore_not_found=True,
                propagation="background",
            )
        except K8sQueryError:
            pass
        try:
            recovery_client.delete_resource(
                "serviceaccount", sa_name, namespace=namespace, ignore_not_found=True
            )
        except K8sQueryError:
            pass

    entries = parse_posix_traversal_output(raw_logs, excluded_paths=excluded_paths)
    merkle_root, ordered = compute_merkle_tree(entries, excluded_paths=excluded_paths)
    duration = round(max(0.0, time.monotonic() - started), 3)
    return PvcSnapshotResult(
        pvc_name=pvc_name,
        namespace=namespace,
        entries=ordered,
        excluded_paths=list(excluded_paths),
        merkle_root=merkle_root,
        scan_duration_seconds=duration,
        inspector_pod_name=job_name,
        read_only_verified=True,
        security_context_verified=True,
    )


def _is_git_hook_path(path: str) -> bool:
    norm = path.lower()
    if norm.endswith(".sample"):
        return False
    return bool(GIT_HOOK_RE.search(norm))


def _is_in_upload_dir(path: str) -> bool:
    norm = path.lower()
    return any(marker in norm for marker in UPLOAD_DIR_MARKERS)


def _has_executable_bit(mode: str) -> bool:
    try:
        return (int(mode, 8) & 0o111) != 0
    except ValueError:
        return False


def _detect_forbidden_artifact(
    entry: FileManifestEntry,
    *,
    contract: RecoveryContractDocument,
    baseline_entry: FileManifestEntry | None,
    baseline_available: bool = True,
) -> tuple[str, FindingSeverity, str] | None:
    """Apply contract-configured forbidden-artifact policies for a PVC file entry."""
    rules = contract.pvc_forensics.artifact_rules
    lower_path = entry.path.lower()
    ext = posixpath.splitext(lower_path)[1]

    if baseline_available and rules.verify_git_hooks_integrity and _is_git_hook_path(entry.path):
        if baseline_entry is None:
            return (
                "GIT_HOOK_MODIFIED",
                "critical",
                f"Unapproved Git hook '{entry.path}' present without baseline entry.",
            )
        if (
            entry.sha256 != baseline_entry.sha256
            or entry.mode != baseline_entry.mode
            or entry.file_type != baseline_entry.file_type
        ):
            return (
                "GIT_HOOK_MODIFIED",
                "critical",
                f"Git hook '{entry.path}' diverged from approved baseline.",
            )

    if rules.forbid_php_in_uploads and entry.file_type == "file" and _is_in_upload_dir(lower_path):
        if ext in PHP_EXTENSIONS:
            return (
                "FORBIDDEN_ARTIFACT_FOUND",
                "critical",
                f"Forbidden PHP script '{entry.path}' detected inside upload directory.",
            )

    if (
        rules.forbid_shell_scripts_in_uploads
        and entry.file_type == "file"
        and _is_in_upload_dir(lower_path)
    ):
        if ext in SHELL_EXTENSIONS:
            return (
                "FORBIDDEN_ARTIFACT_FOUND",
                "critical",
                f"Forbidden shell script '{entry.path}' detected inside upload directory.",
            )

    if (
        baseline_available
        and entry.file_type == "file"
        and lower_path.endswith(".ssh/authorized_keys")
    ):
        if baseline_entry is None or entry.sha256 != baseline_entry.sha256:
            return (
                "FORBIDDEN_ARTIFACT_FOUND",
                "critical",
                f"Unapproved SSH authorized_keys change detected at '{entry.path}'.",
            )

    if rules.forbid_unapproved_executables and entry.file_type == "file":
        if baseline_available:
            baseline_had_exec = baseline_entry is not None and (
                baseline_entry.is_elf or _has_executable_bit(baseline_entry.mode)
            )
            observed_exec = entry.is_elf or _has_executable_bit(entry.mode)
            if observed_exec and not baseline_had_exec:
                reason = "ELF binary" if entry.is_elf else f"executable file (mode {entry.mode})"
                return (
                    "EXECUTABLE_ADDED",
                    "high",
                    f"Unapproved {reason} discovered at '{entry.path}'.",
                )
        elif entry.is_elf:
            return (
                "EXECUTABLE_ADDED",
                "high",
                f"Unapproved ELF binary discovered at '{entry.path}'.",
            )

    return None


def compare_pvc_against_baseline(
    *,
    application_id: str,
    pvc_name: str,
    baseline: PvcBaseline,
    observed: PvcSnapshotResult,
    contract: RecoveryContractDocument,
) -> list[ForensicDiffFinding]:
    """Compare observed PVC entries against approved baseline entries + artifact policies."""
    now_iso = datetime.now(UTC).isoformat()
    evidence_ref = f"pvc-forensics://{observed.namespace}/{pvc_name}"
    raw_entries = (baseline.file_tree_metadata or {}).get("entries") or []
    exclusions = sorted(
        set(
            [str(p) for p in (baseline.excluded_paths or [])]
            + list(contract.pvc_forensics.artifact_rules.excluded_paths)
        )
    )
    baseline_map: dict[str, FileManifestEntry] = {}
    for raw in raw_entries:
        if isinstance(raw, dict):
            entry = FileManifestEntry.from_dict(raw)
            if not is_path_excluded(entry.path, exclusions):
                baseline_map[entry.path] = entry

    observed_map: dict[str, FileManifestEntry] = {
        e.path: e for e in observed.entries if not is_path_excluded(e.path, exclusions)
    }

    findings: list[ForensicDiffFinding] = []
    inspection_cfg = contract.pvc_forensics.inspection

    # Check removed files/hooks
    for path in sorted(set(baseline_map.keys()) - set(observed_map.keys())):
        b_entry = baseline_map[path]
        is_hook = (
            contract.pvc_forensics.artifact_rules.verify_git_hooks_integrity
            and _is_git_hook_path(path)
        )
        cat = "GIT_HOOK_MODIFIED" if is_hook else "DELETED_FILE"
        sev: FindingSeverity = "critical" if is_hook else "medium"
        findings.append(
            ForensicDiffFinding(
                application_id=application_id,
                pvc_id=pvc_name,
                relative_path=path,
                category=cat,
                expected_value=b_entry.sha256 or b_entry.mode,
                observed_value="MISSING",
                severity=sev,
                baseline_version=baseline.version,
                inspection_timestamp=now_iso,
                evidence_ref=evidence_ref,
                explanation=f"Baseline entry '{path}' is missing in restored PVC.",
            )
        )

    # Check added and existing entries
    for path in sorted(observed_map.keys()):
        o_entry = observed_map[path]
        matched_baseline = baseline_map.get(path)

        forbidden = _detect_forbidden_artifact(
            o_entry,
            contract=contract,
            baseline_entry=matched_baseline,
            baseline_available=True,
        )
        if forbidden is not None:
            cat, sev, msg = forbidden
            findings.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path=path,
                    category=cat,
                    expected_value=(
                        (matched_baseline.sha256 or matched_baseline.mode)
                        if matched_baseline
                        else "ABSENT"
                    ),
                    observed_value=o_entry.sha256 or o_entry.mode,
                    severity=sev,
                    baseline_version=baseline.version,
                    inspection_timestamp=now_iso,
                    evidence_ref=evidence_ref,
                    explanation=msg,
                )
            )
            if matched_baseline is None:
                continue

        if matched_baseline is None:
            sensitive = any(m in path.lower() for m in SENSITIVE_PATH_MARKERS)
            findings.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path=path,
                    category="ADDED_FILE",
                    expected_value="ABSENT",
                    observed_value=o_entry.sha256 or o_entry.file_type,
                    severity="high" if sensitive else "medium",
                    baseline_version=baseline.version,
                    inspection_timestamp=now_iso,
                    evidence_ref=evidence_ref,
                    explanation=f"Unexpected file or directory '{path}' not present in baseline.",
                )
            )
            continue

        if inspection_cfg.detect_symlinks and (
            o_entry.file_type != matched_baseline.file_type
            or (
                o_entry.file_type == "symlink"
                and o_entry.symlink_target != matched_baseline.symlink_target
            )
        ):
            findings.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path=path,
                    category="SYMLINK_CHANGED",
                    expected_value=f"{matched_baseline.file_type}:{matched_baseline.symlink_target}",
                    observed_value=f"{o_entry.file_type}:{o_entry.symlink_target}",
                    severity="high",
                    baseline_version=baseline.version,
                    inspection_timestamp=now_iso,
                    evidence_ref=evidence_ref,
                    explanation=f"Symlink or file type altered at '{path}'.",
                )
            )

        if (
            inspection_cfg.scan_file_hashes
            and o_entry.file_type == "file"
            and matched_baseline.file_type == "file"
            and o_entry.sha256 != matched_baseline.sha256
        ):
            findings.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path=path,
                    category="CONTENT_MODIFIED",
                    expected_value=matched_baseline.sha256,
                    observed_value=o_entry.sha256,
                    severity="high",
                    baseline_version=baseline.version,
                    inspection_timestamp=now_iso,
                    evidence_ref=evidence_ref,
                    explanation=f"File content SHA-256 digest changed at '{path}'.",
                )
            )

        if inspection_cfg.scan_permissions and o_entry.mode != matched_baseline.mode:
            findings.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path=path,
                    category="PERMISSION_CHANGED",
                    expected_value=matched_baseline.mode,
                    observed_value=o_entry.mode,
                    severity="medium",
                    baseline_version=baseline.version,
                    inspection_timestamp=now_iso,
                    evidence_ref=evidence_ref,
                    explanation=(
                        f"POSIX permissions altered at '{path}' "
                        f"({matched_baseline.mode} -> {o_entry.mode})."
                    ),
                )
            )

        if inspection_cfg.scan_ownership and (
            o_entry.uid != matched_baseline.uid or o_entry.gid != matched_baseline.gid
        ):
            findings.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path=path,
                    category="OWNERSHIP_CHANGED",
                    expected_value=f"{matched_baseline.uid}:{matched_baseline.gid}",
                    observed_value=f"{o_entry.uid}:{o_entry.gid}",
                    severity="medium",
                    baseline_version=baseline.version,
                    inspection_timestamp=now_iso,
                    evidence_ref=evidence_ref,
                    explanation=(
                        f"UID/GID changed at '{path}' "
                        f"({matched_baseline.uid}:{matched_baseline.gid} "
                        f"-> {o_entry.uid}:{o_entry.gid})."
                    ),
                )
            )

    return findings


def _policy_action_to_outcome(action: PolicyAction) -> Literal["FAIL", "UNKNOWN"]:
    """Map contract PolicyAction into strict validator outcome (never converts missing to PASS)."""
    if action == "REJECT":
        return "FAIL"
    return "UNKNOWN"


def validate_pvc_forensics(
    recovery_client: K8sClusterClient,
    *,
    application_id: str,
    target_namespace: str,
    source_namespace: str,
    contract: RecoveryContractDocument,
    baselines: list[PvcBaseline] | None = None,
    key_registry: PublicKeyRegistry | None = None,
    inspector: PvcInspectorFn | None = None,
) -> tuple[ValidatorFinding, float]:
    """Execute Add-On 1 PVC forensics across contract-required PVCs."""
    evidence_ref = f"pvc-forensics://{target_namespace}"
    cfg = contract.pvc_forensics
    if not cfg.enabled:
        return (
            ValidatorFinding(
                category="pvc_forensics",
                validator_name="pvc_merkle_forensics",
                outcome="SKIPPED_DISABLED",
                mandatory=False,
                evidence_ref=evidence_ref,
                explanation="pvc_forensics is disabled in Recovery Contract.",
            ),
            0.0,
        )

    pvc_names = [req.name for req in contract.storage.required if req.required]
    if not pvc_names:
        return (
            ValidatorFinding(
                category="pvc_forensics",
                validator_name="pvc_merkle_forensics",
                outcome="UNKNOWN",
                mandatory=True,
                failure_code="NO_REQUIRED_PVCS_DECLARED",
                evidence_ref=evidence_ref,
                explanation=(
                    "pvc_forensics is enabled, but contract.storage.required "
                    "defines no required PVCs."
                ),
            ),
            0.0,
        )

    active_inspector: PvcInspectorFn = inspector or (
        lambda client, ns, pvc, excl, timeout: inspect_pvc_readonly(
            client,
            ns,
            pvc,
            excl,
            timeout,
            source_namespace=source_namespace,
        )
    )
    registry = key_registry or PublicKeyRegistry()
    baseline_by_pvc: dict[str, PvcBaseline] = {}
    for b in sorted(baselines or [], key=lambda item: item.version):
        if cfg.baseline.policy_id and b.policy_id != cfg.baseline.policy_id:
            continue
        baseline_by_pvc[b.pvc_name] = b

    all_diffs: list[ForensicDiffFinding] = []
    per_pvc_summaries: list[dict[str, Any]] = []
    total_duration = 0.0
    missing_baselines: list[str] = []
    invalid_signatures: list[dict[str, Any]] = []
    unavailable_pubkeys: list[str] = []
    inspection_errors: list[str] = []

    for pvc_name in pvc_names:
        baseline = baseline_by_pvc.get(pvc_name)
        exclusions = list(cfg.artifact_rules.excluded_paths)
        if baseline is not None:
            exclusions.extend(str(p) for p in (baseline.excluded_paths or []))
        exclusions = sorted(set(exclusions))

        if baseline is None or baseline.approval_status != "approved":
            missing_baselines.append(pvc_name)
            all_diffs.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path="*",
                    category="BASELINE_MISSING",
                    expected_value=cfg.baseline.policy_id,
                    observed_value="NONE" if baseline is None else baseline.approval_status,
                    severity="high",
                    baseline_version=baseline.version if baseline else None,
                    inspection_timestamp=datetime.now(UTC).isoformat(),
                    evidence_ref=f"pvc-forensics://{target_namespace}/{pvc_name}",
                    explanation=(
                        f"No approved PVC baseline found for '{pvc_name}' "
                        f"(policy_id={cfg.baseline.policy_id})."
                    ),
                )
            )
            # Even without an approved baseline, run read-only forbidden-artifact check if enabled
            try:
                snap = active_inspector(
                    recovery_client, target_namespace, pvc_name, exclusions, 120
                )
                total_duration += snap.scan_duration_seconds
                for entry in snap.entries:
                    forbidden = _detect_forbidden_artifact(
                        entry,
                        contract=contract,
                        baseline_entry=None,
                        baseline_available=False,
                    )
                    if forbidden is not None:
                        cat, sev, msg = forbidden
                        all_diffs.append(
                            ForensicDiffFinding(
                                application_id=application_id,
                                pvc_id=pvc_name,
                                relative_path=entry.path,
                                category=cat,
                                expected_value="ABSENT",
                                observed_value=entry.sha256 or entry.mode,
                                severity=sev,
                                baseline_version=None,
                                inspection_timestamp=datetime.now(UTC).isoformat(),
                                evidence_ref=f"pvc-forensics://{target_namespace}/{pvc_name}",
                                explanation=msg,
                            )
                        )
                per_pvc_summaries.append(
                    {
                        "pvc_name": pvc_name,
                        "baseline_status": "missing_or_unapproved",
                        "observed_merkle_root": snap.merkle_root,
                        "entries_inspected": len(snap.entries),
                        "read_only_verified": snap.read_only_verified,
                    }
                )
            except PvcInspectionError as exc:
                inspection_errors.append(f"{pvc_name}: {exc}")
            continue

        sig_check = verify_baseline_manifest_integrity(
            baseline=baseline,
            key_registry=registry,
            signed_manifest_required=cfg.baseline.signed_manifest_required,
            expected_contract_manifest_hash=cfg.baseline.baseline_manifest_hash,
        )
        if not sig_check.verified:
            if sig_check.failure_code == "BASELINE_PUBLIC_KEY_UNAVAILABLE":
                unavailable_pubkeys.append(pvc_name)
            else:
                invalid_signatures.append(
                    {"pvc_name": pvc_name, "message": sig_check.message}
                )
            all_diffs.append(
                ForensicDiffFinding(
                    application_id=application_id,
                    pvc_id=pvc_name,
                    relative_path="*",
                    category="BASELINE_SIGNATURE_INVALID",
                    expected_value=baseline.manifest_hash,
                    observed_value=sig_check.recomputed_manifest_hash,
                    severity="critical",
                    baseline_version=baseline.version,
                    inspection_timestamp=datetime.now(UTC).isoformat(),
                    evidence_ref=f"pvc-forensics://{target_namespace}/{pvc_name}",
                    explanation=sig_check.message,
                )
            )
            continue

        try:
            if inspector is None:
                pvc_obj = recovery_client.get_json(
                    "persistentvolumeclaim", namespace=target_namespace, name=pvc_name
                )
                pvc_phase = str((pvc_obj.get("status") or {}).get("phase") or "")
                if pvc_phase != "Bound":
                    raise PvcInspectionError(
                        f"PVC '{pvc_name}' in '{target_namespace}' has phase "
                        f"'{pvc_phase or 'Unknown'}' (expected Bound)."
                    )
            snap = active_inspector(recovery_client, target_namespace, pvc_name, exclusions, 120)
            total_duration += snap.scan_duration_seconds
        except PvcInspectionError as exc:
            inspection_errors.append(f"{pvc_name}: {exc}")
            continue
        except K8sQueryError as exc:
            inspection_errors.append(f"{pvc_name}: PVC not accessible ({exc})")
            continue

        if not snap.read_only_verified or not snap.security_context_verified:
            inspection_errors.append(
                f"{pvc_name}: forensic Job failed read-only & unprivileged security constraints."
            )
            continue

        diffs = compare_pvc_against_baseline(
            application_id=application_id,
            pvc_name=pvc_name,
            baseline=baseline,
            observed=snap,
            contract=contract,
        )
        all_diffs.extend(diffs)
        merkle_match = snap.merkle_root == baseline.merkle_root and not diffs
        per_pvc_summaries.append(
            {
                "pvc_name": pvc_name,
                "baseline_version": baseline.version,
                "policy_id": baseline.policy_id,
                "expected_merkle_root": baseline.merkle_root,
                "observed_merkle_root": snap.merkle_root,
                "merkle_match": merkle_match,
                "entries_inspected": len(snap.entries),
                "excluded_paths": exclusions,
                "diff_count": len(diffs),
                "read_only_verified": snap.read_only_verified,
            }
        )

    findings_payload: dict[str, Any] = {
        "policy_id": cfg.baseline.policy_id,
        "pvcs": per_pvc_summaries,
        "diff_summary": [d.to_dict() for d in all_diffs],
        "missing_baselines": missing_baselines,
        "invalid_signatures": invalid_signatures,
        "inspection_errors": inspection_errors,
        "scan_duration_seconds": round(total_duration, 3),
        "honesty_note": (
            "Merkle-tree verification establishes filesystem state parity against an approved "
            "baseline only; it does not prove recovered storage is completely malware-free."
        ),
    }

    # Precedence: critical/forbidden findings & invalid signature -> FAIL;
    # inspection crash -> ERROR; missing baseline/pubkey -> mapped decision (never ACCEPT).
    critical_or_modified = [
        d
        for d in all_diffs
        if d.category
        in (
            "GIT_HOOK_MODIFIED",
            "FORBIDDEN_ARTIFACT_FOUND",
            "EXECUTABLE_ADDED",
            "CONTENT_MODIFIED",
            "SYMLINK_CHANGED",
        )
    ]

    if invalid_signatures:
        outcome = _policy_action_to_outcome(cfg.decision.invalid_baseline_action)
        return (
            ValidatorFinding(
                category="pvc_forensics",
                validator_name="pvc_merkle_forensics",
                outcome=outcome,
                mandatory=True,
                failure_code="BASELINE_SIGNATURE_INVALID",
                evidence_ref=evidence_ref,
                explanation=invalid_signatures[0]["message"],
                findings=findings_payload,
            ),
            total_duration,
        )

    if critical_or_modified:
        outcome = _policy_action_to_outcome(cfg.decision.modified_critical_file_action)
        top = critical_or_modified[0]
        return (
            ValidatorFinding(
                category="pvc_forensics",
                validator_name="pvc_merkle_forensics",
                outcome=outcome,
                mandatory=True,
                failure_code=top.category,
                evidence_ref=top.evidence_ref,
                explanation=(
                    f"Detected {len(critical_or_modified)} critical PVC violation(s); "
                    f"first: {top.explanation}"
                ),
                findings=findings_payload,
            ),
            total_duration,
        )

    if inspection_errors:
        return (
            ValidatorFinding(
                category="pvc_forensics",
                validator_name="pvc_merkle_forensics",
                outcome="ERROR",
                mandatory=True,
                failure_code="PVC_FORENSIC_INSPECTION_ERROR",
                evidence_ref=evidence_ref,
                explanation=f"PVC forensic Job failed: {'; '.join(inspection_errors)}",
                findings=findings_payload,
            ),
            total_duration,
        )

    if missing_baselines or unavailable_pubkeys:
        if cfg.baseline.required:
            outcome = _policy_action_to_outcome(cfg.decision.unknown_baseline_action)
            code = "BASELINE_PUBLIC_KEY_UNAVAILABLE" if unavailable_pubkeys else "BASELINE_MISSING"
            return (
                ValidatorFinding(
                    category="pvc_forensics",
                    validator_name="pvc_merkle_forensics",
                    outcome=outcome,
                    mandatory=True,
                    failure_code=code,
                    evidence_ref=evidence_ref,
                    explanation=(
                        f"Required PVC forensic baseline or verification key unavailable for: "
                        f"{missing_baselines or unavailable_pubkeys}."
                    ),
                    findings=findings_payload,
                ),
                total_duration,
            )

    if all_diffs:
        first_diff = all_diffs[0]
        return (
            ValidatorFinding(
                category="pvc_forensics",
                validator_name="pvc_merkle_forensics",
                outcome="FAIL",
                mandatory=True,
                failure_code=first_diff.category,
                evidence_ref=first_diff.evidence_ref,
                explanation=(
                    f"Detected {len(all_diffs)} PVC filesystem discrepancy(s) against baseline."
                ),
                findings=findings_payload,
            ),
            total_duration,
        )

    return (
        ValidatorFinding(
            category="pvc_forensics",
            validator_name="pvc_merkle_forensics",
            outcome="PASS",
            mandatory=True,
            evidence_ref=evidence_ref,
            explanation=(
                f"Verified Merkle roots across {len(per_pvc_summaries)} PVC(s) "
                "using read-only isolated inspection (proves baseline integrity parity only)."
            ),
            findings=findings_payload,
        ),
        total_duration,
    )
