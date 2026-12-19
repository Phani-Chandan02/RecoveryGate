"""Shared validator result dataclasses and read-only/exec Kubernetes helpers."""
from __future__ import annotations

import json
import socket
import subprocess  # noqa: S404  # nosec B404
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from app.contracts.contract_engine import CheckObservation, OutcomeType
from app.recovery.provider import validate_dns1123_name
from app.recovery.velero_provider import default_kubectl_binary, resolve_repo_path

KubectlRunner = Callable[[list[str], str | None, int], subprocess.CompletedProcess[str]]


def default_kubectl_runner(
    cmd: list[str],
    stdin_text: str | None = None,
    timeout_seconds: int = 30,
) -> subprocess.CompletedProcess[str]:
    """Run parameterized CLI commands with shell=False and optional stdin."""
    return subprocess.run(  # nosec B603
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        shell=False,  # noqa: S603
        check=False,
    )


@dataclass(frozen=True)
class ValidatorFinding:
    """Structured validator output persisted to ValidationResult and decision engine."""

    category: str
    validator_name: str
    outcome: OutcomeType
    mandatory: bool
    evidence_ref: str
    explanation: str
    failure_code: str | None = None
    findings: dict[str, Any] = field(default_factory=dict)

    def to_observation(self) -> CheckObservation:
        """Convert to contract_engine CheckObservation."""
        return CheckObservation(
            category=self.category,
            validator_name=self.validator_name,
            outcome=self.outcome,
            mandatory=self.mandatory,
            failure_code=self.failure_code,
            explanation=self.explanation,
            evidence_ref=self.evidence_ref,
        )


def _find_free_localhost_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class K8sQueryError(RuntimeError):
    """Raised when querying Kubernetes state fails."""


class K8sClusterClient:
    """Read-only/exec kubectl wrapper bound to a single cluster kubeconfig."""

    def __init__(
        self,
        kubeconfig_path: str,
        *,
        kubectl_binary: str | None = None,
        runner: KubectlRunner | None = None,
    ) -> None:
        self.kubeconfig_path = resolve_repo_path(kubeconfig_path)
        self.kubectl_binary = default_kubectl_binary(kubectl_binary)
        self._run = runner or default_kubectl_runner

    def get_json(
        self,
        resource: str,
        *,
        namespace: str | None = None,
        name: str | None = None,
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        """Execute `kubectl get <resource> [name] -o json` and return parsed JSON object."""
        cmd = [
            self.kubectl_binary,
            "--kubeconfig",
            self.kubeconfig_path,
        ]
        if namespace is not None:
            validate_dns1123_name(namespace, field_name="namespace")
            cmd.extend(["-n", namespace])
        cmd.extend(["get", resource])
        if name is not None:
            validate_dns1123_name(name, field_name="resource_name")
            cmd.append(name)
        cmd.extend(["-o", "json"])

        try:
            res = self._run(cmd, None, timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise K8sQueryError(f"Timed out querying Kubernetes {resource}") from exc
        except FileNotFoundError as exc:
            raise K8sQueryError(f"kubectl binary not found: {self.kubectl_binary}") from exc

        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            raise K8sQueryError(f"kubectl get {resource} failed: {err}")

        try:
            parsed = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            raise K8sQueryError(f"Invalid JSON from kubectl get {resource}") from exc
        if not isinstance(parsed, dict):
            raise K8sQueryError(f"Unexpected JSON shape from kubectl get {resource}")
        return parsed

    def apply_json(
        self,
        manifest: dict[str, Any],
        *,
        namespace: str | None = None,
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        """Apply a Kubernetes manifest JSON via `kubectl apply -f - -o json`."""
        cmd = [self.kubectl_binary, "--kubeconfig", self.kubeconfig_path]
        if namespace is not None:
            validate_dns1123_name(namespace, field_name="namespace")
            cmd.extend(["-n", namespace])
        cmd.extend(["apply", "-f", "-", "-o", "json"])
        try:
            res = self._run(cmd, json.dumps(manifest), timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise K8sQueryError("Timed out applying Kubernetes manifest") from exc
        except FileNotFoundError as exc:
            raise K8sQueryError(f"kubectl binary not found: {self.kubectl_binary}") from exc

        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            raise K8sQueryError(f"kubectl apply failed: {err}")
        try:
            parsed = json.loads(res.stdout) if res.stdout.strip() else {}
        except json.JSONDecodeError as exc:
            raise K8sQueryError("Invalid JSON from kubectl apply") from exc
        return parsed if isinstance(parsed, dict) else {}

    def delete_resource(
        self,
        resource: str,
        name: str,
        *,
        namespace: str | None = None,
        ignore_not_found: bool = True,
        propagation: str | None = None,
        timeout_seconds: int = 30,
    ) -> None:
        """Delete a Kubernetes resource safely."""
        validate_dns1123_name(name, field_name="resource_name")
        cmd = [self.kubectl_binary, "--kubeconfig", self.kubeconfig_path]
        if namespace is not None:
            validate_dns1123_name(namespace, field_name="namespace")
            cmd.extend(["-n", namespace])
        cmd.extend(["delete", resource, name])
        if ignore_not_found:
            cmd.append("--ignore-not-found=true")
        if propagation is not None:
            cmd.append(f"--cascade={propagation.lower()}")
        try:
            res = self._run(cmd, None, timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise K8sQueryError(f"Timed out deleting {resource}/{name}") from exc
        except FileNotFoundError as exc:
            raise K8sQueryError(f"kubectl binary not found: {self.kubectl_binary}") from exc

        if res.returncode != 0 and not ignore_not_found:
            err = (res.stderr or res.stdout or "").strip()
            raise K8sQueryError(f"kubectl delete {resource}/{name} failed: {err}")

    def wait_for(
        self,
        resource: str,
        name: str,
        *,
        condition: str,
        namespace: str,
        timeout_seconds: int = 90,
    ) -> None:
        """Wait for a Kubernetes resource condition via `kubectl wait`."""
        validate_dns1123_name(namespace, field_name="namespace")
        validate_dns1123_name(name, field_name="resource_name")
        cmd = [
            self.kubectl_binary,
            "--kubeconfig",
            self.kubeconfig_path,
            "-n",
            namespace,
            "wait",
            f"--for={condition}",
            f"{resource}/{name}",
            f"--timeout={max(5, int(timeout_seconds))}s",
        ]
        try:
            res = self._run(cmd, None, max(timeout_seconds + 10, 30))
        except subprocess.TimeoutExpired as exc:
            raise K8sQueryError(
                f"Timed out waiting on {resource}/{name} ({condition})"
            ) from exc
        except FileNotFoundError as exc:
            raise K8sQueryError(f"kubectl binary not found: {self.kubectl_binary}") from exc

        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            raise K8sQueryError(f"kubectl wait {resource}/{name} failed: {err}")

    def get_logs(
        self,
        resource_ref: str,
        *,
        namespace: str,
        container: str | None = None,
        timeout_seconds: int = 30,
    ) -> str:
        """Fetch stdout/stderr logs from a Pod or Job (`job/<name>`)."""
        validate_dns1123_name(namespace, field_name="namespace")
        cmd = [
            self.kubectl_binary,
            "--kubeconfig",
            self.kubeconfig_path,
            "-n",
            namespace,
            "logs",
            resource_ref,
        ]
        if container is not None:
            validate_dns1123_name(container, field_name="container")
            cmd.extend(["-c", container])
        try:
            res = self._run(cmd, None, timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise K8sQueryError(f"Timed out reading logs for {resource_ref}") from exc
        except FileNotFoundError as exc:
            raise K8sQueryError(f"kubectl binary not found: {self.kubectl_binary}") from exc

        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            raise K8sQueryError(f"kubectl logs {resource_ref} failed: {err}")
        return res.stdout

    def exec_in_pod(
        self,
        namespace: str,
        pod_name: str,
        command: list[str],
        *,
        container: str | None = None,
        stdin_text: str | None = None,
        timeout_seconds: int = 30,
    ) -> subprocess.CompletedProcess[str]:
        """Execute an isolated verification command inside a Kubernetes Pod."""
        validate_dns1123_name(namespace, field_name="namespace")
        validate_dns1123_name(pod_name, field_name="pod_name")
        cmd = [
            self.kubectl_binary,
            "--kubeconfig",
            self.kubeconfig_path,
            "-n",
            namespace,
            "exec",
        ]
        if stdin_text is not None:
            cmd.append("-i")
        if container is not None:
            validate_dns1123_name(container, field_name="container")
            cmd.extend(["-c", container])
        cmd.extend([pod_name, "--", *command])

        try:
            return self._run(cmd, stdin_text, timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise K8sQueryError(f"Timed out executing inside pod {pod_name}") from exc
        except FileNotFoundError as exc:
            raise K8sQueryError(f"kubectl binary not found: {self.kubectl_binary}") from exc

    def auth_can_i(
        self,
        verb: str,
        resource: str,
        *,
        as_user: str,
        namespace: str | None = None,
        timeout_seconds: int = 15,
    ) -> bool:
        """Evaluate Kubernetes RBAC permission via `kubectl auth can-i --as=...`."""
        cmd = [
            self.kubectl_binary,
            "--kubeconfig",
            self.kubeconfig_path,
            "auth",
            "can-i",
            verb,
            resource,
            f"--as={as_user}",
        ]
        if namespace is not None:
            validate_dns1123_name(namespace, field_name="namespace")
            cmd.extend(["-n", namespace])
        try:
            res = self._run(cmd, None, timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise K8sQueryError(f"Timed out running auth can-i for {as_user}") from exc
        except FileNotFoundError as exc:
            raise K8sQueryError(f"kubectl binary not found: {self.kubectl_binary}") from exc

        answer = (res.stdout or "").strip().lower()
        if answer == "yes":
            return True
        if answer == "no":
            return False
        err = (res.stderr or res.stdout or "").strip()
        raise K8sQueryError(f"Unexpected output from kubectl auth can-i: {err}")

    @contextmanager
    def port_forward(
        self,
        namespace: str,
        resource: str,
        remote_port: int,
        *,
        wait_seconds: float = 15.0,
    ) -> Iterator[int]:
        """Temporarily forward a local ephemeral port to a service/pod and tear down safely."""
        validate_dns1123_name(namespace, field_name="namespace")
        local_port = _find_free_localhost_port()
        cmd = [
            self.kubectl_binary,
            "--kubeconfig",
            self.kubeconfig_path,
            "-n",
            namespace,
            "port-forward",
            resource,
            f"{local_port}:{remote_port}",
            "--address",
            "127.0.0.1",
        ]
        proc = subprocess.Popen(  # nosec B603
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,  # noqa: S603
        )
        try:
            deadline = time.monotonic() + wait_seconds
            connected = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    stderr = proc.stderr.read() if proc.stderr else ""
                    raise K8sQueryError(
                        f"kubectl port-forward exited early ({proc.returncode}): {stderr.strip()}"
                    )
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.settimeout(0.5)
                    if probe.connect_ex(("127.0.0.1", local_port)) == 0:
                        connected = True
                        break
                time.sleep(0.25)
            if not connected:
                raise K8sQueryError(
                    f"Timed out waiting for port-forward {resource}:{remote_port}"
                )
            yield local_port
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
