"""Abstract RecoveryProvider interface and shared recovery safety controls."""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

DNS_1123_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
ALLOWED_RECOVERY_NAMESPACE_PREFIX = "recovery-drill-"
FORBIDDEN_NAMESPACES = frozenset(
    {
        "default",
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "velero",
        "local-path-storage",
        "gitea",
        "wordpress",
        "prod",
        "production",
    }
)


class RecoveryProviderError(RuntimeError):
    """Base error raised by recovery providers."""


class RecoveryTransientError(RecoveryProviderError):
    """Retryable infrastructure or backup-provider error."""


class RecoveryPermanentError(RecoveryProviderError):
    """Non-retryable provider error."""


class RecoverySafetyError(RecoveryPermanentError):
    """Raised when an operation threatens source or production environments."""


def validate_dns1123_name(value: str, *, field_name: str = "resource") -> str:
    """Validate that a Kubernetes/Velero resource name is strictly DNS-1123 safe."""
    if not DNS_1123_RE.match(value):
        raise RecoverySafetyError(
            f"Invalid {field_name} name '{value}': must match Kubernetes DNS-1123 label rules"
        )
    return value


def validate_source_backup_namespace(namespace: str) -> str:
    """Ensure backups target application namespaces rather than cluster internals."""
    validate_dns1123_name(namespace, field_name="source_namespace")
    if namespace in {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "velero",
        "local-path-storage",
    }:
        raise RecoverySafetyError(
            f"Refusing backup of system namespace '{namespace}'"
        )
    return namespace


def validate_disposable_recovery_target(
    target_namespace: str,
    *,
    source_namespace: str | None = None,
    source_kubeconfig: str | None = None,
    recovery_kubeconfig: str | None = None,
) -> str:
    """Enforce strict isolation before restoring into or deleting a target namespace."""
    validate_dns1123_name(target_namespace, field_name="target_namespace")
    if not target_namespace.startswith(ALLOWED_RECOVERY_NAMESPACE_PREFIX):
        raise RecoverySafetyError(
            f"Target namespace '{target_namespace}' must begin with "
            f"'{ALLOWED_RECOVERY_NAMESPACE_PREFIX}' to protect source/production workloads"
        )
    if target_namespace in FORBIDDEN_NAMESPACES:
        raise RecoverySafetyError(
            f"Target namespace '{target_namespace}' is explicitly forbidden"
        )
    if source_namespace and target_namespace == source_namespace:
        raise RecoverySafetyError(
            "Refusing operation where target namespace equals source namespace "
            f"'{source_namespace}'"
        )
    if source_kubeconfig and recovery_kubeconfig:
        src_resolved = Path(source_kubeconfig).resolve()
        rec_resolved = Path(recovery_kubeconfig).resolve()
        if src_resolved == rec_resolved:
            raise RecoverySafetyError(
                "SOURCE_KUBECONFIG and RECOVERY_KUBECONFIG resolve to the same file; "
                "refusing restore without explicit cluster isolation"
            )
    return target_namespace


@dataclass(frozen=True)
class BackupMetadata:
    """Structured metadata for a Velero/provider recovery point."""

    backup_name: str
    backup_uid: str | None
    provider: str
    storage_location: str
    phase: str
    created_at: datetime
    completed_at: datetime | None = None
    errors: int = 0
    warnings: int = 0
    included_namespaces: list[str] = field(default_factory=list)
    raw_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RestoreStartResult:
    """Identifiers captured immediately upon initiating an isolated restore."""

    restore_name: str
    restore_uid: str
    backup_name: str
    target_namespace: str
    target_namespace_uid: str
    phase: str


@dataclass(frozen=True)
class RestoreStatusResult:
    """Current execution status of an in-progress or finished restore."""

    restore_name: str
    restore_uid: str
    phase: str
    errors: int = 0
    warnings: int = 0
    items_restored: int = 0
    total_items: int = 0
    pod_volume_restores_completed: int = 0
    pod_volume_restores_failed: int = 0
    raw_status: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class WorkloadReadinessResult:
    """Basic Kubernetes workload & PVC readiness observation post-restore."""

    ready: bool
    pods_total: int
    pods_ready: int
    pvcs_total: int
    pvcs_bound: int
    pvc_uids: list[str] = field(default_factory=list)
    pod_details: list[dict[str, Any]] = field(default_factory=list)
    pvc_details: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class CleanupResult:
    """Result of cleaning up disposable recovery resources."""

    target_namespace: str
    restore_name: str | None
    namespace_deleted: bool
    restore_deleted: bool
    details: str


class RecoveryProvider(ABC):
    """Provider-agnostic interface for backup inventory and isolated restoration."""

    @abstractmethod
    def list_recovery_points(
        self, namespace: str | None = None
    ) -> list[BackupMetadata]:
        """List available recovery points, optionally filtered by source namespace."""

    @abstractmethod
    def create_backup(
        self,
        backup_name: str,
        namespace: str,
        *,
        wait: bool = True,
        timeout_seconds: int = 300,
    ) -> BackupMetadata:
        """Create a backup of the given application namespace."""

    @abstractmethod
    def collect_backup_metadata(self, backup_name: str) -> BackupMetadata:
        """Fetch full metadata for a specific backup."""

    @abstractmethod
    def start_restore(
        self,
        backup_name: str,
        source_namespace: str,
        target_namespace: str,
        *,
        restore_name: str,
        drill_id: str | None = None,
    ) -> RestoreStartResult:
        """Start an isolated restoration into a disposable target namespace."""

    @abstractmethod
    def get_restore_status(self, restore_name: str) -> RestoreStatusResult:
        """Query current restore status and PodVolumeRestore progress."""

    @abstractmethod
    def wait_for_workloads_ready(
        self,
        target_namespace: str,
        *,
        timeout_seconds: int = 180,
        poll_interval_seconds: float = 3.0,
    ) -> WorkloadReadinessResult:
        """Wait until restored Pods are Ready and PVCs are Bound (or timeout)."""

    @abstractmethod
    def cleanup_test_resources(
        self,
        target_namespace: str,
        restore_name: str | None = None,
    ) -> CleanupResult:
        """Safely delete disposable recovery namespace and restore CRs."""
