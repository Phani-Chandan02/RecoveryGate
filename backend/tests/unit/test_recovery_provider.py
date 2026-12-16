"""Unit tests for RecoveryProvider safety guards and VeleroProvider command handling."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from app.recovery.provider import (
    RecoveryPermanentError,
    RecoverySafetyError,
    RecoveryTransientError,
    validate_disposable_recovery_target,
    validate_dns1123_name,
    validate_source_backup_namespace,
)
from app.recovery.velero_provider import VeleroConfig, VeleroProvider


def _ok_proc(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=cmd or ["kubectl"],
        returncode=0,
        stdout=stdout,
        stderr="",
    )


def _err_proc(
    stderr: str,
    code: int = 1,
    cmd: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=cmd or ["kubectl"],
        returncode=code,
        stdout="",
        stderr=stderr,
    )


def test_safety_guards_reject_source_production_and_identical_kubeconfigs(tmp_path: Path) -> None:
    src_kc = tmp_path / "src.kubeconfig"
    rec_kc = tmp_path / "rec.kubeconfig"
    src_kc.write_text("source", encoding="utf-8")
    rec_kc.write_text("recovery", encoding="utf-8")

    # Valid disposable namespace and distinct kubeconfigs pass
    assert (
        validate_disposable_recovery_target(
            "recovery-drill-1234abcd",
            source_namespace="gitea",
            source_kubeconfig=str(src_kc),
            recovery_kubeconfig=str(rec_kc),
        )
        == "recovery-drill-1234abcd"
    )

    with pytest.raises(RecoverySafetyError, match="DNS-1123"):
        validate_dns1123_name("Bad_Name!")

    for forbidden in ("gitea", "default", "kube-system", "velero", "prod", "production"):
        with pytest.raises(RecoverySafetyError, match="recovery-drill-"):
            validate_disposable_recovery_target(forbidden)

    with pytest.raises(RecoverySafetyError, match="system namespace"):
        validate_source_backup_namespace("kube-system")

    with pytest.raises(RecoverySafetyError, match="source namespace"):
        validate_disposable_recovery_target(
            "recovery-drill-same",
            source_namespace="recovery-drill-same",
        )

    with pytest.raises(RecoverySafetyError, match="same file"):
        validate_disposable_recovery_target(
            "recovery-drill-1234abcd",
            source_namespace="gitea",
            source_kubeconfig=str(src_kc),
            recovery_kubeconfig=str(src_kc),
        )


def test_velero_list_and_create_backup_and_error_classification(tmp_path: Path) -> None:
    src_kc = tmp_path / "src.yaml"
    rec_kc = tmp_path / "rec.yaml"
    src_kc.write_text("src", encoding="utf-8")
    rec_kc.write_text("rec", encoding="utf-8")

    backup_list_json = {
        "items": [
            {
                "metadata": {
                    "name": "b-old",
                    "uid": "u-1",
                    "creationTimestamp": "2026-12-01T10:00:00Z",
                },
                "spec": {"includedNamespaces": ["gitea"], "storageLocation": "default"},
                "status": {"phase": "Completed", "errors": 0, "warnings": 0},
            },
            {
                "metadata": {
                    "name": "b-other",
                    "uid": "u-2",
                    "creationTimestamp": "2026-12-03T10:00:00Z",
                },
                "spec": {"includedNamespaces": ["other-ns"], "storageLocation": "default"},
                "status": {"phase": "Completed", "errors": 0, "warnings": 0},
            },
            {
                "metadata": {
                    "name": "b-new",
                    "uid": "u-3",
                    "creationTimestamp": "2026-12-02T10:00:00Z",
                },
                "spec": {"includedNamespaces": ["gitea"], "storageLocation": "default"},
                "status": {"phase": "Completed", "errors": 0, "warnings": 1},
            },
        ]
    }
    recorded_cmds: list[list[str]] = []

    def fake_runner(cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(cmd)
        if "backups.velero.io" in cmd and "get" in cmd:
            if "b-created" in cmd:
                return _ok_proc(
                    json.dumps(
                        {
                            "metadata": {
                                "name": "b-created",
                                "uid": "u-4",
                                "creationTimestamp": "2026-12-10T10:00:00Z",
                            },
                            "spec": {"includedNamespaces": ["gitea"], "storageLocation": "default"},
                            "status": {"phase": "Completed", "errors": 0, "warnings": 0},
                        }
                    ),
                    cmd,
                )
            return _ok_proc(json.dumps(backup_list_json), cmd)
        if "backup" in cmd and "create" in cmd:
            return _ok_proc("Backup created", cmd)
        return _err_proc("unexpected command", 1, cmd)

    provider = VeleroProvider(
        VeleroConfig(
            source_kubeconfig=str(src_kc),
            recovery_kubeconfig=str(rec_kc),
            velero_binary="velero",
            kubectl_binary="kubectl",
        ),
        runner=fake_runner,
    )

    points = provider.list_recovery_points(namespace="gitea")
    assert [p.backup_name for p in points] == ["b-new", "b-old"]
    assert points[0].warnings == 1

    created = provider.create_backup("b-created", "gitea", wait=True)
    assert created.backup_name == "b-created"
    assert created.phase == "Completed"
    assert str(src_kc) in recorded_cmds[1]

    # Transient vs permanent error classification
    transient_provider = VeleroProvider(
        VeleroConfig(source_kubeconfig=str(src_kc), recovery_kubeconfig=str(rec_kc)),
        runner=lambda c, _t: _err_proc("dial tcp 127.0.0.1:6443: connection refused", 1, c),
    )
    with pytest.raises(RecoveryTransientError):
        transient_provider.list_recovery_points()

    permanent_provider = VeleroProvider(
        VeleroConfig(source_kubeconfig=str(src_kc), recovery_kubeconfig=str(rec_kc)),
        runner=lambda c, _t: _err_proc("forbidden: RBAC denied", 1, c),
    )
    with pytest.raises(RecoveryPermanentError):
        permanent_provider.list_recovery_points()


def test_velero_restore_readiness_and_safe_cleanup(tmp_path: Path) -> None:
    src_kc = tmp_path / "src.yaml"
    rec_kc = tmp_path / "rec.yaml"
    src_kc.write_text("src", encoding="utf-8")
    rec_kc.write_text("rec", encoding="utf-8")

    ns_labels = {"recoverygate.io/disposable": "true", "recoverygate.io/drill-id": "d-1"}
    deleted_targets: list[list[str]] = []

    def runner(cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
        if "backups.velero.io" in cmd and "gitea-poc-backup-02" in cmd:
            return _ok_proc(json.dumps({"status": {"phase": "Completed"}}), cmd)
        if "create" in cmd and "namespace" in cmd:
            return _ok_proc(
                json.dumps({"metadata": {"name": "recovery-drill-1111", "uid": "ns-uid-1"}}),
                cmd,
            )
        if "label" in cmd and "namespace" in cmd:
            return _ok_proc("labeled", cmd)
        if "restore" in cmd and "create" in cmd:
            return _ok_proc("restore created", cmd)
        if "get" in cmd and "restores.velero.io" in cmd:
            return _ok_proc(
                json.dumps(
                    {
                        "metadata": {"name": "rg-1", "uid": "rest-uid-1"},
                        "status": {
                            "phase": "Completed",
                            "errors": 0,
                            "warnings": 1,
                            "progress": {"itemsRestored": 20, "totalItems": 20},
                        },
                    }
                ),
                cmd,
            )
        if "get" in cmd and "podvolumerestores.velero.io" in cmd:
            return _ok_proc(
                json.dumps(
                    {
                        "items": [
                            {"status": {"phase": "Completed"}},
                            {"status": {"phase": "Completed"}},
                        ]
                    }
                ),
                cmd,
            )
        if "get" in cmd and "pods" in cmd:
            return _ok_proc(
                json.dumps(
                    {
                        "items": [
                            {
                                "metadata": {"name": "gitea-0"},
                                "status": {
                                    "phase": "Running",
                                    "conditions": [{"type": "Ready", "status": "True"}],
                                },
                            }
                        ]
                    }
                ),
                cmd,
            )
        if "get" in cmd and "pvc" in cmd:
            return _ok_proc(
                json.dumps(
                    {
                        "items": [
                            {
                                "metadata": {"name": "gitea-data", "uid": "pvc-uid-1"},
                                "status": {"phase": "Bound"},
                            }
                        ]
                    }
                ),
                cmd,
            )
        if "get" in cmd and "namespace" in cmd:
            return _ok_proc(json.dumps({"metadata": {"labels": ns_labels}}), cmd)
        if "delete" in cmd:
            deleted_targets.append(cmd)
            return _ok_proc("deleted", cmd)
        return _err_proc(f"unhandled {cmd}", 1, cmd)

    provider = VeleroProvider(
        VeleroConfig(source_kubeconfig=str(src_kc), recovery_kubeconfig=str(rec_kc)),
        runner=runner,
    )
    start_res = provider.start_restore(
        backup_name="gitea-poc-backup-02",
        source_namespace="gitea",
        target_namespace="recovery-drill-1111",
        restore_name="rg-1",
        drill_id="d-1",
    )
    assert start_res.restore_uid == "rest-uid-1"
    assert start_res.target_namespace_uid == "ns-uid-1"

    status_res = provider.get_restore_status("rg-1")
    assert status_res.phase == "Completed"
    assert status_res.pod_volume_restores_completed == 2
    assert status_res.pod_volume_restores_failed == 0

    readiness = provider.wait_for_workloads_ready(
        "recovery-drill-1111",
        timeout_seconds=5,
        poll_interval_seconds=0.0,
    )
    assert readiness.ready is True
    assert readiness.pvc_uids == ["pvc-uid-1"]

    # Refuse cleanup if disposable label is missing
    ns_labels.clear()
    with pytest.raises(RecoverySafetyError, match="disposable=true"):
        provider.cleanup_test_resources("recovery-drill-1111", restore_name="rg-1")
    assert deleted_targets == []

    # Cleanup succeeds once label is present
    ns_labels["recoverygate.io/disposable"] = "true"
    cleanup = provider.cleanup_test_resources("recovery-drill-1111", restore_name="rg-1")
    assert cleanup.namespace_deleted is True
    assert cleanup.restore_deleted is True
    assert len(deleted_targets) == 2
