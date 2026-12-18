"""Velero + kubectl adapter implementing the RecoveryProvider interface."""
from __future__ import annotations

import json
import os
import shutil
import subprocess  # noqa: S404  # nosec B404
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.recovery.provider import (
    BackupMetadata,
    CleanupResult,
    RecoveryPermanentError,
    RecoveryProvider,
    RecoveryProviderError,
    RecoverySafetyError,
    RecoveryTransientError,
    RestoreStartResult,
    RestoreStatusResult,
    WorkloadReadinessResult,
    validate_disposable_recovery_target,
    validate_dns1123_name,
    validate_source_backup_namespace,
)

CommandRunner = Callable[[list[str], int], subprocess.CompletedProcess[str]]


def resolve_binary(configured: str, fallback_candidates: list[Path]) -> str:
    """Resolve CLI binary via PATH or known Windows install locations."""
    found = shutil.which(configured)
    if found:
        return found
    for candidate in fallback_candidates:
        if candidate.is_file():
            return str(candidate)
    return configured


def default_kubectl_binary(configured: str | None = None) -> str:
    """Return resolved kubectl binary path including Docker Desktop fallback."""
    local_appdata = Path(os.environ.get("LOCALAPPDATA", ""))
    fallbacks = [
        local_appdata
        / "Programs"
        / "DockerDesktop"
        / "resources"
        / "bin"
        / "kubectl.exe"
    ]
    return resolve_binary(configured or settings.KUBECTL_BINARY, fallbacks)


def resolve_repo_path(path_str: str) -> str:
    """Resolve repo-root-relative paths cleanly even when CWD is backend/."""
    candidate = Path(path_str)
    if candidate.is_absolute() or candidate.exists():
        return str(candidate)
    repo_root = Path(__file__).resolve().parents[3]
    resolved = repo_root / candidate
    if resolved.exists():
        return str(resolved)
    return path_str


def default_command_runner(
    cmd: list[str], timeout_seconds: int
) -> subprocess.CompletedProcess[str]:
    """Execute a parameterised CLI command safely without shell interpolation."""
    return subprocess.run(  # nosec B603
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        shell=False,  # noqa: S603
        check=False,
    )


def _parse_iso_dt(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    normalized = value.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized)


def _parse_velero_backup_item(item: dict[str, Any]) -> BackupMetadata:
    meta = item.get("metadata", {})
    spec = item.get("spec", {})
    status = item.get("status", {})
    return BackupMetadata(
        backup_name=str(meta.get("name", "")),
        backup_uid=meta.get("uid"),
        provider="velero",
        storage_location=str(spec.get("storageLocation", "default")),
        phase=str(status.get("phase", "Unknown")),
        created_at=_parse_iso_dt(
            status.get("startTimestamp") or meta.get("creationTimestamp")
        ),
        completed_at=(
            _parse_iso_dt(status["completionTimestamp"])
            if status.get("completionTimestamp")
            else None
        ),
        errors=int(status.get("errors") or 0),
        warnings=int(status.get("warnings") or 0),
        included_namespaces=list(spec.get("includedNamespaces") or []),
        raw_metadata={"spec": spec, "status": status},
    )


@dataclass
class VeleroConfig:
    """Configuration for VeleroProvider cluster separation."""

    source_kubeconfig: str
    recovery_kubeconfig: str
    velero_namespace: str = "velero"
    storage_location: str = "default"
    velero_binary: str = "velero"
    kubectl_binary: str = "kubectl"
    command_timeout_seconds: int = 120


class VeleroProvider(RecoveryProvider):
    """Concrete RecoveryProvider integrating Velero CLI and Kubernetes."""

    def __init__(
        self,
        config: VeleroConfig | None = None,
        *,
        runner: CommandRunner | None = None,
    ) -> None:
        local_appdata = Path(os.environ.get("LOCALAPPDATA", ""))
        velero_fallbacks = [local_appdata / "Programs" / "velero" / "velero.exe"]
        if config is None:
            config = VeleroConfig(
                source_kubeconfig=resolve_repo_path(settings.SOURCE_KUBECONFIG),
                recovery_kubeconfig=resolve_repo_path(settings.RECOVERY_KUBECONFIG),
                velero_namespace=settings.VELERO_NAMESPACE,
                storage_location=settings.VELERO_BACKUP_STORAGE_LOCATION,
                velero_binary=resolve_binary(settings.VELERO_BINARY, velero_fallbacks),
                kubectl_binary=default_kubectl_binary(),
            )
        else:
            config.source_kubeconfig = resolve_repo_path(config.source_kubeconfig)
            config.recovery_kubeconfig = resolve_repo_path(config.recovery_kubeconfig)
            config.velero_binary = resolve_binary(config.velero_binary, velero_fallbacks)
            config.kubectl_binary = default_kubectl_binary(config.kubectl_binary)
        self.config = config
        self._run = runner or default_command_runner

    def _exec(
        self, cmd: list[str], *, timeout: int | None = None
    ) -> subprocess.CompletedProcess[str]:
        try:
            res = self._run(cmd, timeout or self.config.command_timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise RecoveryTransientError(f"Command timed out: {cmd[0]}") from exc
        except FileNotFoundError as exc:
            raise RecoveryPermanentError(f"Required CLI binary not found: {cmd[0]}") from exc

        if res.returncode != 0:
            err_msg = (res.stderr or res.stdout or "").strip()
            lowered = err_msg.lower()
            if any(
                hint in lowered
                for hint in ("connection refused", "timed out", "eof", "not found", "unavailable")
            ):
                raise RecoveryTransientError(f"Command failed ({cmd[0]}): {err_msg}")
            raise RecoveryPermanentError(f"Command failed ({cmd[0]}): {err_msg}")
        return res

    def _exec_json(
        self, cmd: list[str], *, timeout: int | None = None
    ) -> dict[str, Any]:
        res = self._exec(cmd, timeout=timeout)
        try:
            parsed = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise RecoveryPermanentError(
                f"Expected JSON output from {cmd[0]}, got: {res.stdout[:200]}"
            ) from exc
        if not isinstance(parsed, dict):
            raise RecoveryPermanentError(f"Unexpected JSON root from {cmd[0]}")
        return parsed

    def list_recovery_points(
        self, namespace: str | None = None
    ) -> list[BackupMetadata]:
        if namespace is not None:
            validate_dns1123_name(namespace, field_name="namespace")
        data = self._exec_json(
            [
                self.config.kubectl_binary,
                "--kubeconfig",
                self.config.source_kubeconfig,
                "-n",
                self.config.velero_namespace,
                "get",
                "backups.velero.io",
                "-o",
                "json",
            ]
        )
        items = data.get("items") or []
        results: list[BackupMetadata] = []
        for item in items:
            meta = _parse_velero_backup_item(item)
            if namespace is None or namespace in meta.included_namespaces:
                results.append(meta)
        results.sort(key=lambda m: m.created_at, reverse=True)
        return results

    def create_backup(
        self,
        backup_name: str,
        namespace: str,
        *,
        wait: bool = True,
        timeout_seconds: int = 300,
    ) -> BackupMetadata:
        validate_dns1123_name(backup_name, field_name="backup_name")
        validate_source_backup_namespace(namespace)

        cmd = [
            self.config.velero_binary,
            "backup",
            "create",
            backup_name,
            "--kubeconfig",
            self.config.source_kubeconfig,
            "--namespace",
            self.config.velero_namespace,
            "--include-namespaces",
            namespace,
            "--storage-location",
            self.config.storage_location,
        ]
        if wait:
            cmd.append("--wait")
        self._exec(cmd, timeout=timeout_seconds)
        return self.collect_backup_metadata(backup_name)

    def collect_backup_metadata(self, backup_name: str) -> BackupMetadata:
        validate_dns1123_name(backup_name, field_name="backup_name")
        item = self._exec_json(
            [
                self.config.kubectl_binary,
                "--kubeconfig",
                self.config.source_kubeconfig,
                "-n",
                self.config.velero_namespace,
                "get",
                "backups.velero.io",
                backup_name,
                "-o",
                "json",
            ]
        )
        return _parse_velero_backup_item(item)

    def _ensure_backup_synced_on_recovery(
        self, backup_name: str, *, timeout_seconds: int = 90
    ) -> None:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                item = self._exec_json(
                    [
                        self.config.kubectl_binary,
                        "--kubeconfig",
                        self.config.recovery_kubeconfig,
                        "-n",
                        self.config.velero_namespace,
                        "get",
                        "backups.velero.io",
                        backup_name,
                        "-o",
                        "json",
                    ]
                )
                phase = (item.get("status") or {}).get("phase")
                if phase == "Completed":
                    return
            except RecoveryProviderError:
                pass
            time.sleep(3)
        raise RecoveryTransientError(
            f"Backup '{backup_name}' did not sync as Completed on recovery cluster "
            f"within {timeout_seconds}s"
        )

    def _create_isolated_namespace(
        self, target_namespace: str, *, drill_id: str | None = None
    ) -> str:
        """Create (or verify existing disposable) isolated namespace on recovery cluster."""
        try:
            ns_obj = self._exec_json(
                [
                    self.config.kubectl_binary,
                    "--kubeconfig",
                    self.config.recovery_kubeconfig,
                    "create",
                    "namespace",
                    target_namespace,
                    "-o",
                    "json",
                ]
            )
            self._exec(
                [
                    self.config.kubectl_binary,
                    "--kubeconfig",
                    self.config.recovery_kubeconfig,
                    "label",
                    "namespace",
                    target_namespace,
                    "recoverygate.io/disposable=true",
                    f"recoverygate.io/drill-id={drill_id or 'manual'}",
                    "--overwrite",
                ]
            )
        except RecoveryPermanentError as exc:
            if "alreadyexists" not in str(exc).lower() and "already exists" not in str(exc).lower():
                raise
            ns_obj = self._exec_json(
                [
                    self.config.kubectl_binary,
                    "--kubeconfig",
                    self.config.recovery_kubeconfig,
                    "get",
                    "namespace",
                    target_namespace,
                    "-o",
                    "json",
                ]
            )
            labels = (ns_obj.get("metadata") or {}).get("labels") or {}
            if labels.get("recoverygate.io/disposable") != "true":
                raise RecoverySafetyError(
                    f"Existing namespace '{target_namespace}' lacks label "
                    "recoverygate.io/disposable=true"
                ) from exc

        uid = str((ns_obj.get("metadata") or {}).get("uid") or "")
        if not uid:
            raise RecoveryPermanentError(
                f"Created namespace '{target_namespace}' has no UID"
            )
        return uid

    def start_restore(
        self,
        backup_name: str,
        source_namespace: str,
        target_namespace: str,
        *,
        restore_name: str,
        drill_id: str | None = None,
    ) -> RestoreStartResult:
        validate_dns1123_name(backup_name, field_name="backup_name")
        validate_dns1123_name(restore_name, field_name="restore_name")
        validate_source_backup_namespace(source_namespace)
        validate_disposable_recovery_target(
            target_namespace,
            source_namespace=source_namespace,
            source_kubeconfig=self.config.source_kubeconfig,
            recovery_kubeconfig=self.config.recovery_kubeconfig,
        )

        self._ensure_backup_synced_on_recovery(backup_name)
        ns_uid = self._create_isolated_namespace(target_namespace, drill_id=drill_id)

        self._exec(
            [
                self.config.velero_binary,
                "restore",
                "create",
                restore_name,
                "--kubeconfig",
                self.config.recovery_kubeconfig,
                "--namespace",
                self.config.velero_namespace,
                "--from-backup",
                backup_name,
                "--include-namespaces",
                source_namespace,
                "--namespace-mappings",
                f"{source_namespace}:{target_namespace}",
            ]
        )

        restore_obj = self._exec_json(
            [
                self.config.kubectl_binary,
                "--kubeconfig",
                self.config.recovery_kubeconfig,
                "-n",
                self.config.velero_namespace,
                "get",
                "restores.velero.io",
                restore_name,
                "-o",
                "json",
            ]
        )
        meta = restore_obj.get("metadata") or {}
        status = restore_obj.get("status") or {}
        return RestoreStartResult(
            restore_name=restore_name,
            restore_uid=str(meta.get("uid") or ""),
            backup_name=backup_name,
            target_namespace=target_namespace,
            target_namespace_uid=ns_uid,
            phase=str(status.get("phase") or "New"),
        )

    def get_restore_status(self, restore_name: str) -> RestoreStatusResult:
        validate_dns1123_name(restore_name, field_name="restore_name")
        restore_obj = self._exec_json(
            [
                self.config.kubectl_binary,
                "--kubeconfig",
                self.config.recovery_kubeconfig,
                "-n",
                self.config.velero_namespace,
                "get",
                "restores.velero.io",
                restore_name,
                "-o",
                "json",
            ]
        )
        meta = restore_obj.get("metadata") or {}
        status = restore_obj.get("status") or {}
        progress = status.get("progress") or {}

        # Inspect PodVolumeRestores associated with this restore
        pvr_data = self._exec_json(
            [
                self.config.kubectl_binary,
                "--kubeconfig",
                self.config.recovery_kubeconfig,
                "-n",
                self.config.velero_namespace,
                "get",
                "podvolumerestores.velero.io",
                "-l",
                f"velero.io/restore-name={restore_name}",
                "-o",
                "json",
            ]
        )
        pvr_items = pvr_data.get("items") or []
        pvr_done = sum(
            1 for i in pvr_items if (i.get("status") or {}).get("phase") == "Completed"
        )
        pvr_failed = sum(
            1 for i in pvr_items if (i.get("status") or {}).get("phase") == "Failed"
        )

        return RestoreStatusResult(
            restore_name=restore_name,
            restore_uid=str(meta.get("uid") or ""),
            phase=str(status.get("phase") or "Unknown"),
            errors=int(status.get("errors") or 0),
            warnings=int(status.get("warnings") or 0),
            items_restored=int(progress.get("itemsRestored") or 0),
            total_items=int(progress.get("totalItems") or 0),
            pod_volume_restores_completed=pvr_done,
            pod_volume_restores_failed=pvr_failed,
            raw_status=status,
        )

    def wait_for_workloads_ready(
        self,
        target_namespace: str,
        *,
        timeout_seconds: int = 180,
        poll_interval_seconds: float = 3.0,
    ) -> WorkloadReadinessResult:
        validate_disposable_recovery_target(
            target_namespace,
            source_kubeconfig=self.config.source_kubeconfig,
            recovery_kubeconfig=self.config.recovery_kubeconfig,
        )
        deadline = time.monotonic() + timeout_seconds
        last_result: WorkloadReadinessResult | None = None

        while time.monotonic() < deadline:
            pods_obj = self._exec_json(
                [
                    self.config.kubectl_binary,
                    "--kubeconfig",
                    self.config.recovery_kubeconfig,
                    "-n",
                    target_namespace,
                    "get",
                    "pods",
                    "-o",
                    "json",
                ]
            )
            pvcs_obj = self._exec_json(
                [
                    self.config.kubectl_binary,
                    "--kubeconfig",
                    self.config.recovery_kubeconfig,
                    "-n",
                    target_namespace,
                    "get",
                    "pvc",
                    "-o",
                    "json",
                ]
            )

            pods = pods_obj.get("items") or []
            pvcs = pvcs_obj.get("items") or []

            pod_details: list[dict[str, Any]] = []
            pods_ready = 0
            for pod in pods:
                name = (pod.get("metadata") or {}).get("name", "")
                phase = (pod.get("status") or {}).get("phase", "")
                conditions = (pod.get("status") or {}).get("conditions") or []
                is_ready = any(
                    c.get("type") == "Ready" and c.get("status") == "True"
                    for c in conditions
                )
                if is_ready:
                    pods_ready += 1
                pod_details.append({"name": name, "phase": phase, "ready": is_ready})

            pvc_details: list[dict[str, Any]] = []
            pvc_uids: list[str] = []
            pvcs_bound = 0
            for pvc in pvcs:
                meta = pvc.get("metadata") or {}
                pvc_phase = (pvc.get("status") or {}).get("phase", "")
                if pvc_phase == "Bound":
                    pvcs_bound += 1
                if meta.get("uid"):
                    pvc_uids.append(str(meta["uid"]))
                pvc_details.append(
                    {"name": meta.get("name", ""), "uid": meta.get("uid"), "phase": pvc_phase}
                )

            all_ready = (
                len(pods) > 0
                and pods_ready == len(pods)
                and pvcs_bound == len(pvcs)
            )
            last_result = WorkloadReadinessResult(
                ready=all_ready,
                pods_total=len(pods),
                pods_ready=pods_ready,
                pvcs_total=len(pvcs),
                pvcs_bound=pvcs_bound,
                pvc_uids=pvc_uids,
                pod_details=pod_details,
                pvc_details=pvc_details,
            )
            if all_ready:
                return last_result
            time.sleep(poll_interval_seconds)

        if last_result is not None:
            return WorkloadReadinessResult(
                ready=False,
                pods_total=last_result.pods_total,
                pods_ready=last_result.pods_ready,
                pvcs_total=last_result.pvcs_total,
                pvcs_bound=last_result.pvcs_bound,
                pvc_uids=last_result.pvc_uids,
                pod_details=last_result.pod_details,
                pvc_details=last_result.pvc_details,
                error=(
                    f"Timed out after {timeout_seconds}s waiting for workloads "
                    f"in {target_namespace}"
                ),
            )
        return WorkloadReadinessResult(
            ready=False,
            pods_total=0,
            pods_ready=0,
            pvcs_total=0,
            pvcs_bound=0,
            error=f"No workload data collected before {timeout_seconds}s timeout",
        )

    def cleanup_test_resources(
        self,
        target_namespace: str,
        restore_name: str | None = None,
    ) -> CleanupResult:
        validate_disposable_recovery_target(
            target_namespace,
            source_kubeconfig=self.config.source_kubeconfig,
            recovery_kubeconfig=self.config.recovery_kubeconfig,
        )

        # Verify namespace carries disposable label before deleting
        ns_deleted = False
        try:
            ns_obj = self._exec_json(
                [
                    self.config.kubectl_binary,
                    "--kubeconfig",
                    self.config.recovery_kubeconfig,
                    "get",
                    "namespace",
                    target_namespace,
                    "-o",
                    "json",
                ]
            )
            labels = (ns_obj.get("metadata") or {}).get("labels") or {}
            if labels.get("recoverygate.io/disposable") != "true":
                raise RecoverySafetyError(
                    f"Refusing cleanup: namespace '{target_namespace}' lacks label "
                    "recoverygate.io/disposable=true"
                )
            self._exec(
                [
                    self.config.kubectl_binary,
                    "--kubeconfig",
                    self.config.recovery_kubeconfig,
                    "delete",
                    "namespace",
                    target_namespace,
                    "--wait=false",
                ]
            )
            ns_deleted = True
        except RecoveryTransientError as exc:
            if "not found" not in str(exc).lower():
                raise

        restore_deleted = False
        if restore_name:
            validate_dns1123_name(restore_name, field_name="restore_name")
            try:
                self._exec(
                    [
                        self.config.kubectl_binary,
                        "--kubeconfig",
                        self.config.recovery_kubeconfig,
                        "-n",
                        self.config.velero_namespace,
                        "delete",
                        "restores.velero.io",
                        restore_name,
                        "--ignore-not-found=true",
                        "--wait=false",
                    ]
                )
                restore_deleted = True
            except RecoveryProviderError:
                restore_deleted = False

        return CleanupResult(
            target_namespace=target_namespace,
            restore_name=restore_name,
            namespace_deleted=ns_deleted,
            restore_deleted=restore_deleted,
            details="Disposable recovery resources cleaned up",
        )
