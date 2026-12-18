"""Unit tests for infrastructure, configuration comparison, PostgreSQL, and Gitea validators."""
from __future__ import annotations

import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from app.contracts.contract_engine import load_and_validate_contract
from app.contracts.schemas import RecoveryContractDocument
from app.validation.base import K8sClusterClient, K8sQueryError
from app.validation.database_validator import validate_postgresql_integrity
from app.validation.gitea_validator import validate_gitea_and_functional_workflows
from app.validation.infrastructure_validator import validate_infrastructure_and_config


def _build_contract(
    *,
    min_repos: int = 1,
    require_gitea_auth: bool = False,
) -> RecoveryContractDocument:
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
    depends_on: ["postgres"]
storage:
  required:
    - name: "gitea-shared-storage"
      required: true
    - name: "data-gitea-postgresql-0"
      required: true
functional_checks:
  - id: "login"
    type: "http_workflow"
    endpoint: "/api/v1/user"
    required: true
    parameters:
      require_auth: {"true" if require_gitea_auth else "false"}
  - id: "repo_list"
    type: "repository_validation"
    required: true
    parameters:
      expected_repo: "pocuser/recoverygate-poc-repo"
  - id: "repo_clone"
    type: "git_operation"
    required: true
    parameters:
      repo: "pocuser/recoverygate-poc-repo"
      expected_file: "recovery-marker.txt"
      expected_commit_sha: "ece4b462a4cc89dfae6bfd80c14c9f302540caca"
  - id: "db_custom"
    type: "database_query"
    required: true
    parameters:
      sql: "SELECT count(*) FROM public.repository"
      expected_min_rows: 1
data_integrity:
  database_checks: true
  repository_integrity: true
  expected_min_repositories: {min_repos}
security:
  approved_image_required: true
  enforce_non_root: true
  require_network_policy: true
  trivy_scan: false
  cosign_verify: false
evidence:
  capture_restore_duration: true
  capture_recovery_point: true
  generate_signed_report: true
"""
    res = load_and_validate_contract(raw)
    assert res.valid and res.document is not None
    return res.document


def _k8s_ok(payload: dict[str, Any]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["kubectl"], 0, json.dumps(payload), "")


def test_infrastructure_and_config_drift_validators(tmp_path: Path) -> None:
    kc_src = tmp_path / "src.yaml"
    kc_rec = tmp_path / "rec.yaml"
    kc_src.write_text("s", encoding="utf-8")
    kc_rec.write_text("r", encoding="utf-8")
    contract = _build_contract()

    src_objects: dict[str, dict[str, Any]] = {
        "deployments": {
            "items": [
                {
                    "metadata": {"name": "gitea"},
                    "spec": {
                        "replicas": 1,
                        "template": {
                            "spec": {
                                "containers": [
                                    {"image": "docker.gitea.com/gitea:1.27.0-rootless"}
                                ]
                            }
                        },
                    },
                    "status": {"readyReplicas": 1},
                }
            ]
        },
        "statefulsets": {
            "items": [
                {
                    "metadata": {"name": "gitea-postgresql"},
                    "spec": {
                        "replicas": 1,
                        "template": {
                            "spec": {
                                "containers": [
                                    {
                                        "image": (
                                            "docker.io/bitnamilegacy/postgresql:"
                                            "17.6.0-debian-12-r4"
                                        )
                                    }
                                ]
                            }
                        },
                    },
                    "status": {"readyReplicas": 1},
                }
            ]
        },
        "services": {
            "items": [
                {
                    "metadata": {"name": "gitea-http"},
                    "spec": {"selector": {"app": "gitea"}, "ports": [{"port": 3000}]},
                }
            ]
        },
        "configmaps": {
            "items": [{"metadata": {"name": "gitea-cfg"}, "data": {"APP_NAME": "Gitea"}}]
        },
        "secrets": {
            "items": [
                {
                    "metadata": {"name": "gitea-postgresql"},
                    "type": "Opaque",
                    "data": {"password": "SUPER_SECRET_NEVER_EXPOSED"},
                }
            ]
        },
    }

    rec_objects: dict[str, dict[str, Any]] = {
        **src_objects,
        "pvc": {
            "items": [
                {
                    "metadata": {"name": "gitea-shared-storage", "uid": "u1"},
                    "status": {"phase": "Bound"},
                },
                {
                    "metadata": {"name": "data-gitea-postgresql-0", "uid": "u2"},
                    "status": {"phase": "Bound"},
                },
            ]
        },
        "pods": {
            "items": [
                {
                    "metadata": {"name": "gitea-0"},
                    "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                }
            ]
        },
        "endpoints": {
            "items": [
                {
                    "metadata": {"name": "gitea-http"},
                    "subsets": [{"addresses": [{"ip": "10.0.0.2"}]}],
                }
            ]
        },
    }

    def run_rec(cmd: list[str], _stdin: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res_name = cmd[cmd.index("get") + 1]
        return _k8s_ok(rec_objects[res_name])

    def run_src(cmd: list[str], _stdin: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res_name = cmd[cmd.index("get") + 1]
        return _k8s_ok(src_objects[res_name])

    rec_client = K8sClusterClient(str(kc_rec), kubectl_binary="kubectl", runner=run_rec)
    src_client = K8sClusterClient(str(kc_src), kubectl_binary="kubectl", runner=run_src)

    ok_findings = validate_infrastructure_and_config(
        rec_client,
        target_namespace="recovery-drill-ok",
        contract=contract,
        source_client=src_client,
        source_namespace="gitea",
    )
    assert all(f.outcome == "PASS" for f in ok_findings)
    # Secret values must never appear in config findings
    assert "SUPER_SECRET_NEVER_EXPOSED" not in json.dumps([f.findings for f in ok_findings])

    # Missing PVC + unready service + missing ConfigMap key -> FAIL
    rec_objects["pvc"] = {
        "items": [
            {
                "metadata": {"name": "gitea-shared-storage", "uid": "u1"},
                "status": {"phase": "Bound"},
            }
        ]
    }
    rec_objects["endpoints"] = {"items": [{"metadata": {"name": "gitea-http"}, "subsets": []}]}
    rec_objects["configmaps"] = {"items": []}

    fail_findings = validate_infrastructure_and_config(
        rec_client,
        target_namespace="recovery-drill-bad",
        contract=contract,
        source_client=src_client,
        source_namespace="gitea",
    )
    by_name = {f.validator_name: f for f in fail_findings}
    assert by_name["pvc:data-gitea-postgresql-0"].failure_code == "MISSING_REQUIRED_PVC"
    assert by_name["service_availability"].failure_code == "SERVICE_ENDPOINTS_UNAVAILABLE"
    assert by_name["configuration_comparison"].failure_code == "CONFIG_DRIFT_DETECTED"

    # Without source baseline, config comparison returns UNKNOWN (not PASS)
    no_src = validate_infrastructure_and_config(
        rec_client,
        target_namespace="recovery-drill-bad",
        contract=contract,
        source_client=None,
    )
    assert {f.validator_name: f.outcome for f in no_src}["configuration_comparison"] == "UNKNOWN"


def test_postgresql_integrity_validator(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    contract = _build_contract(min_repos=1)

    pg_pods = {
        "items": [
            {
                "metadata": {
                    "name": "gitea-postgresql-0",
                    "labels": {"app.kubernetes.io/name": "postgresql"},
                },
                "spec": {"containers": [{"name": "postgresql"}]},
                "status": {"phase": "Running"},
            }
        ]
    }

    def ok_runner(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            return _k8s_ok(pg_pods)
        if "pg_isready" in " ".join(cmd):
            return subprocess.CompletedProcess(cmd, 0, "accepting connections", "")
        if stdin_text and "pg_tables" in stdin_text:
            return subprocess.CompletedProcess(cmd, 0, "0/1CD2C28\nrepository,user\n", "")
        if stdin_text and "pg_current_wal_lsn" not in stdin_text and 'public."user"' in stdin_text:
            return subprocess.CompletedProcess(cmd, 0, "2\n1\n1733932756\n", "")
        return subprocess.CompletedProcess(cmd, 0, "1\n", "")

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=ok_runner)
    findings = validate_postgresql_integrity(
        client, target_namespace="recovery-drill-1", contract=contract
    )
    by_name = {f.validator_name: f for f in findings}
    assert by_name["database_integrity"].outcome == "PASS"
    assert by_name["database_integrity"].findings["gitea_repository_count"] == 1
    assert by_name["database_query:db_custom"].outcome == "PASS"

    # Reject non-SELECT unsafe SQL cleanly
    unsafe_contract = _build_contract(min_repos=1)
    unsafe_contract.functional_checks[-1].parameters["sql"] = "DROP TABLE repository;"
    unsafe_res = validate_postgresql_integrity(
        client, target_namespace="recovery-drill-1", contract=unsafe_contract
    )
    assert {f.validator_name: f.outcome for f in unsafe_res}["database_query:db_custom"] == "ERROR"

    # Empty repository table below expected_min_repositories -> FAIL
    high_min = _build_contract(min_repos=5)
    fail_res = validate_postgresql_integrity(
        client, target_namespace="recovery-drill-1", contract=high_min
    )
    assert fail_res[0].outcome == "FAIL"
    assert fail_res[0].failure_code == "REPO_COUNT_BELOW_MINIMUM"

    # Missing DB credentials -> UNKNOWN (not FAIL or PASS)
    def auth_err_runner(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            return _k8s_ok(pg_pods)
        if "pg_isready" in " ".join(cmd):
            return subprocess.CompletedProcess(cmd, 0, "ok", "")
        return subprocess.CompletedProcess(
            cmd, 2, "", "psql: error: fe_sendauth: no password supplied"
        )

    auth_client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=auth_err_runner)
    unknown_res = validate_postgresql_integrity(
        auth_client, target_namespace="recovery-drill-1", contract=contract
    )
    assert unknown_res[0].outcome == "UNKNOWN"
    assert unknown_res[0].failure_code == "DB_CREDENTIALS_UNAVAILABLE"

    # Query error -> ERROR
    def boom_runner(
        _cmd: list[str], _stdin: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("no kubectl")

    err_client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=boom_runner)
    err_res = validate_postgresql_integrity(
        err_client, target_namespace="recovery-drill-1", contract=contract
    )
    assert err_res[0].outcome == "ERROR"
    assert isinstance(K8sQueryError("x"), Exception)


def test_gitea_http_auth_and_git_clone_validator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    rec_client = K8sClusterClient(str(kc), kubectl_binary="kubectl")

    class _MockGiteaHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/healthz":
                self._send_json(200, {"status": "pass"})
            elif self.path == "/api/v1/repos/search":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "data": [{"full_name": "pocuser/recoverygate-poc-repo", "empty": False}],
                    },
                )
            elif self.path == "/api/v1/user":
                if self.headers.get("Authorization"):
                    self._send_json(200, {"username": "pocuser"})
                else:
                    self._send_json(401, {"message": "unauthorized"})
            else:
                self._send_json(404, {"message": "not found"})

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockGiteaHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def fake_git(cmd: list[str], _timeout: int) -> subprocess.CompletedProcess[str]:
        if "clone" in cmd:
            dest = Path(cmd[-1])
            dest.mkdir(parents=True, exist_ok=True)
            (dest / "recovery-marker.txt").write_text("marker", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "cloned", "")
        if "fsck" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "rev-parse" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, "ece4b462a4cc89dfae6bfd80c14c9f302540caca\n", ""
            )
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected")

    try:
        # 1. Missing credentials for required auth check -> UNKNOWN (never PASS)
        monkeypatch.delenv("RECOVERYGATE_GITEA_TEST_USER", raising=False)
        monkeypatch.delenv("RECOVERYGATE_GITEA_TEST_PASSWORD", raising=False)
        contract_auth = _build_contract(require_gitea_auth=True)
        res_no_creds = validate_gitea_and_functional_workflows(
            rec_client,
            target_namespace="recovery-drill-1",
            contract=contract_auth,
            base_url_override=f"http://127.0.0.1:{port}",
            git_runner=fake_git,
        )
        by_name = {f.validator_name: f for f in res_no_creds}
        assert by_name["http_workflow:login"].outcome == "UNKNOWN"
        assert by_name["http_workflow:login"].failure_code == "CREDENTIALS_UNAVAILABLE"
        assert by_name["repository_validation:repo_list"].outcome == "PASS"
        assert by_name["git_operation:repo_clone"].outcome == "PASS"
        assert by_name["repository_integrity"].outcome == "PASS"

        # 2. Configured credentials -> HTTP auth passes
        monkeypatch.setenv("RECOVERYGATE_GITEA_TEST_USER", "pocuser")
        monkeypatch.setenv("RECOVERYGATE_GITEA_TEST_PASSWORD", "test-pass")
        res_auth = validate_gitea_and_functional_workflows(
            rec_client,
            target_namespace="recovery-drill-1",
            contract=contract_auth,
            base_url_override=f"http://127.0.0.1:{port}",
            git_runner=fake_git,
        )
        by_name_auth = {f.validator_name: f for f in res_auth}
        assert by_name_auth["http_workflow:login"].outcome == "PASS"
    finally:
        server.shutdown()
        server.server_close()
