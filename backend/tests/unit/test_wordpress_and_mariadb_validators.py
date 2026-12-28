"""Unit tests for MariaDB and WordPress functional, DB integrity, and suite routing."""
from __future__ import annotations

import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import pytest

from app.contracts.contract_engine import load_and_validate_contract
from app.contracts.schemas import RecoveryContractDocument
from app.validation.base import K8sClusterClient
from app.validation.database_validator import (
    validate_database_integrity,
    validate_mariadb_integrity,
)
from app.validation.suite import run_drill_validation_suite
from app.validation.wordpress_validator import validate_wordpress_and_functional_workflows


def _build_wp_contract(
    *,
    min_posts: int = 1,
    database_checks: bool = True,
    trivy_scan: bool = False,
) -> tuple[RecoveryContractDocument, Any]:
    raw = f"""
contract_version: "1.0"
application:
  name: "wordpress-platform"
  criticality: "medium"
recovery_objectives:
  rto_seconds: 1200
  rpo_seconds: 600
components:
  - name: "mariadb"
    type: "database"
    criticality: "critical"
    image_reference: "mariadb:10.11"
  - name: "wordpress"
    type: "application"
    criticality: "high"
    image_reference: "wordpress:6.5-apache"
    depends_on: ["mariadb"]
storage:
  required:
    - name: "wordpress-data"
      required: true
    - name: "mariadb-data"
      required: true
functional_checks:
  - id: "homepage"
    type: "http_workflow"
    endpoint: "/"
    required: true
  - id: "admin_login"
    type: "http_workflow"
    endpoint: "/wp-login.php"
    required: true
  - id: "page_retrieval"
    type: "http_workflow"
    endpoint: "/wp-json/wp/v2/posts"
    required: true
    parameters:
      expected_min_posts: {min_posts}
  - id: "media_upload"
    type: "file_operation"
    endpoint: "/wp-json/wp/v2/media"
    required: false
  - id: "wp_db_posts"
    type: "database_query"
    required: true
    parameters:
      sql: "SELECT ID FROM wp_posts WHERE post_status = 'publish'"
      expected_min_rows: {min_posts}
data_integrity:
  database_checks: {"true" if database_checks else "false"}
  repository_integrity: false
  expected_min_posts: {min_posts}
security:
  approved_image_required: true
  enforce_non_root: false
  require_network_policy: true
  trivy_scan: {"true" if trivy_scan else "false"}
  cosign_verify: false
evidence:
  capture_restore_duration: false
  capture_recovery_point: false
  generate_signed_report: false
"""
    res = load_and_validate_contract(raw)
    assert res.valid and res.document is not None and res.assessment_plan is not None
    return res.document, res.assessment_plan


def _k8s_ok(payload: dict[str, Any]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["kubectl"], 0, json.dumps(payload), "")


def test_mariadb_integrity_validator_and_dispatch(tmp_path: Path) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    contract, _ = _build_wp_contract(min_posts=1)

    maria_pods = {
        "items": [
            {
                "metadata": {
                    "name": "mariadb-0",
                    "labels": {"app.kubernetes.io/name": "mariadb"},
                },
                "spec": {"containers": [{"name": "mariadb"}]},
                "status": {"phase": "Running"},
            }
        ]
    }

    def ok_runner(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            return _k8s_ok(maria_pods)
        if "ping" in " ".join(cmd):
            return subprocess.CompletedProcess(cmd, 0, "mysqld is alive", "")
        if stdin_text and "information_schema.tables" in stdin_text:
            return subprocess.CompletedProcess(
                cmd, 0, "10.11.10-MariaDB\nwp_options,wp_posts,wp_users\n", ""
            )
        if stdin_text and "post_status = 'publish'" in stdin_text and "`wp_posts`" in stdin_text:
            return subprocess.CompletedProcess(cmd, 0, "1\n2\n1735300000\n", "")
        return subprocess.CompletedProcess(cmd, 0, "1\n2\n", "")

    client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=ok_runner)
    findings = validate_database_integrity(
        client, target_namespace="recovery-drill-wp", contract=contract
    )
    by_name = {f.validator_name: f for f in findings}
    assert by_name["database_integrity"].outcome == "PASS"
    assert by_name["database_integrity"].findings["engine"] == "mariadb"
    assert by_name["database_integrity"].findings["wordpress_published_post_count"] == 2
    assert by_name["database_query:wp_db_posts"].outcome == "PASS"

    # Reject destructive SQL cleanly
    unsafe_contract, _ = _build_wp_contract(min_posts=1)
    unsafe_contract.functional_checks[-1].parameters["sql"] = "DELETE FROM wp_posts;"
    unsafe_res = validate_mariadb_integrity(
        client, target_namespace="recovery-drill-wp", contract=unsafe_contract
    )
    assert (
        {f.validator_name: f.outcome for f in unsafe_res}["database_query:wp_db_posts"] == "ERROR"
    )

    # Post count below minimum -> FAIL
    high_min, _ = _build_wp_contract(min_posts=10)
    fail_res = validate_mariadb_integrity(
        client, target_namespace="recovery-drill-wp", contract=high_min
    )
    assert fail_res[0].outcome == "FAIL"
    assert fail_res[0].failure_code == "POST_COUNT_BELOW_MINIMUM"

    # Auth failure -> UNKNOWN (not PASS)
    def auth_fail_runner(
        cmd: list[str], _stdin: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            return _k8s_ok(maria_pods)
        return subprocess.CompletedProcess(
            cmd, 1, "", "ERROR 1045 (28000): Access denied for user 'root' (using password: NO)"
        )

    auth_client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=auth_fail_runner)
    unk = validate_mariadb_integrity(
        auth_client, target_namespace="recovery-drill-wp", contract=contract
    )
    assert unk[0].outcome == "UNKNOWN"
    assert unk[0].failure_code == "DB_CREDENTIALS_UNAVAILABLE"

    # Disabled DB checks + no custom DB query -> SKIPPED_DISABLED
    disabled_doc, _ = _build_wp_contract(database_checks=False)
    disabled_doc.functional_checks = []
    skipped = validate_mariadb_integrity(
        client, target_namespace="recovery-drill-wp", contract=disabled_doc
    )
    assert skipped[0].outcome == "SKIPPED_DISABLED"


def test_wordpress_http_auth_posts_and_media_validator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    rec_client = K8sClusterClient(str(kc), kubectl_binary="kubectl")
    state: dict[str, Any] = {"db_error": False, "plain_permalinks": False}

    class _MockWpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/":
                if state["db_error"]:
                    self._send(
                        200, "text/html", b"<h1>Error establishing a database connection</h1>"
                    )
                else:
                    self._send(200, "text/html", b"<html><title>RecoveryGate WP</title></html>")
            elif self.path == "/wp-login.php":
                self._send(
                    200,
                    "text/html",
                    b'<form name="loginform"><input name="log" id="user_login" /></form>',
                )
            elif self.path == "/wp-admin/":
                cookie = self.headers.get("Cookie", "")
                if "wordpress_logged_in_ok=1" in cookie:
                    self._send(200, "text/html", b"<html><body>Dashboard</body></html>")
                else:
                    self.send_response(302)
                    self.send_header("Location", "/wp-login.php")
                    self.end_headers()
            elif (
                (self.path == "/wp-json/wp/v2/posts" and not state["plain_permalinks"])
                or self.path == "/?rest_route=/wp/v2/posts"
            ):
                self._send(
                    200,
                    "application/json",
                    json.dumps([{"id": 1, "title": {"rendered": "Hello world!"}}]).encode("utf-8"),
                )
            elif (
                (self.path == "/wp-json/wp/v2/media" and not state["plain_permalinks"])
                or self.path == "/?rest_route=/wp/v2/media"
            ):
                self._send(
                    200,
                    "application/json",
                    json.dumps(
                        [{"id": 2, "source_url": "http://localhost/wp-content/uploads/marker.txt"}]
                    ).encode("utf-8"),
                )
            elif self.path == "/wp-content/uploads/marker.txt":
                self._send(200, "text/plain", b"recoverygate-wp-media-ok")
            else:
                self._send(404, "text/plain", b"not found")

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/wp-login.php":
                self._send(404, "text/plain", b"not found")
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8")
            form = parse_qs(body)
            if form.get("log") == ["wpadmin"] and form.get("pwd") == ["wp-pass-ok"]:
                self.send_response(302)
                self.send_header("Location", "/wp-admin/")
                self.send_header("Set-Cookie", "wordpress_logged_in_ok=1; Path=/")
                self.end_headers()
            else:
                self._send(200, "text/html", b"<div id='login_error'>Invalid password</div>")

        def _send(self, code: int, ctype: str, payload: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockWpHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        contract, _ = _build_wp_contract(min_posts=1)

        # 1. Missing WP credentials -> admin_login returns UNKNOWN (never PASS)
        monkeypatch.delenv("RECOVERYGATE_WORDPRESS_TEST_USER", raising=False)
        monkeypatch.delenv("RECOVERYGATE_WORDPRESS_TEST_PASSWORD", raising=False)
        res_unk = validate_wordpress_and_functional_workflows(
            rec_client,
            target_namespace="recovery-drill-wp",
            contract=contract,
            base_url_override=f"http://127.0.0.1:{port}",
        )
        by_unk = {f.validator_name: f for f in res_unk}
        assert by_unk["http_workflow:homepage"].outcome == "PASS"
        assert by_unk["http_workflow:admin_login"].outcome == "UNKNOWN"
        assert by_unk["http_workflow:admin_login"].failure_code == "CREDENTIALS_UNAVAILABLE"
        assert by_unk["http_workflow:page_retrieval"].outcome == "PASS"
        assert by_unk["file_operation:media_upload"].outcome == "PASS"

        # 2. Bad password -> admin_login FAILs
        monkeypatch.setenv("RECOVERYGATE_WORDPRESS_TEST_USER", "wpadmin")
        monkeypatch.setenv("RECOVERYGATE_WORDPRESS_TEST_PASSWORD", "wrong")
        res_bad_pw = validate_wordpress_and_functional_workflows(
            rec_client,
            target_namespace="recovery-drill-wp",
            contract=contract,
            base_url_override=f"http://127.0.0.1:{port}",
        )
        assert {f.validator_name: f for f in res_bad_pw}["http_workflow:admin_login"].outcome == (
            "FAIL"
        )

        # 3. DB error banner on homepage -> FAIL even though HTTP status is 200
        monkeypatch.setenv("RECOVERYGATE_WORDPRESS_TEST_PASSWORD", "wp-pass-ok")
        state["db_error"] = True
        res_banner = validate_wordpress_and_functional_workflows(
            rec_client,
            target_namespace="recovery-drill-wp",
            contract=contract,
            base_url_override=f"http://127.0.0.1:{port}",
        )
        hp_fail = {f.validator_name: f for f in res_banner}["http_workflow:homepage"]
        assert hp_fail.outcome == "FAIL"
        assert hp_fail.failure_code == "WORDPRESS_RUNTIME_ERROR_BANNER"

        # 4. Healthy app + valid credentials -> all PASS
        state["db_error"] = False
        res_ok = validate_wordpress_and_functional_workflows(
            rec_client,
            target_namespace="recovery-drill-wp",
            contract=contract,
            base_url_override=f"http://127.0.0.1:{port}",
        )
        assert all(f.outcome == "PASS" for f in res_ok)

        # 5. Plain permalinks (/wp-json -> 404, fallback to ?rest_route=...) -> still PASS
        state["plain_permalinks"] = True
        res_plain = validate_wordpress_and_functional_workflows(
            rec_client,
            target_namespace="recovery-drill-wp",
            contract=contract,
            base_url_override=f"http://127.0.0.1:{port}",
        )
        assert all(f.outcome == "PASS" for f in res_plain)
    finally:
        server.shutdown()
        server.server_close()


def test_wordpress_suite_routes_and_evaluates_decision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kc = tmp_path / "rec.yaml"
    kc.write_text("r", encoding="utf-8")
    doc, plan = _build_wp_contract(min_posts=1, trivy_scan=False)
    doc.functional_checks = [
        fc for fc in doc.functional_checks if fc.type != "http_workflow" or fc.id == "homepage"
    ]
    from app.contracts.contract_engine import build_assessment_plan

    plan = build_assessment_plan(doc)

    state = {
        "pvc": {
            "items": [
                {"metadata": {"name": "wordpress-data", "uid": "p1"}, "status": {"phase": "Bound"}},
                {"metadata": {"name": "mariadb-data", "uid": "p2"}, "status": {"phase": "Bound"}},
            ]
        },
        "pods": {
            "items": [
                {
                    "metadata": {"name": "mariadb-0", "labels": {"app": "mariadb"}},
                    "spec": {
                        "serviceAccountName": "default",
                        "containers": [{"name": "mariadb", "image": "mariadb:10.11"}],
                    },
                    "status": {
                        "phase": "Running",
                        "conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [{"name": "mariadb", "imageID": "sha256:" + "1" * 64}],
                    },
                },
                {
                    "metadata": {"name": "wordpress-0", "labels": {"app": "wordpress"}},
                    "spec": {
                        "serviceAccountName": "default",
                        "containers": [{"name": "wordpress", "image": "wordpress:6.5-apache"}],
                    },
                    "status": {
                        "phase": "Running",
                        "conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [
                            {"name": "wordpress", "imageID": "sha256:" + "2" * 64}
                        ],
                    },
                },
            ]
        },
        "services": {
            "items": [
                {"metadata": {"name": "mariadb"}, "spec": {"selector": {"app": "mariadb"}}},
                {"metadata": {"name": "wordpress"}, "spec": {"selector": {"app": "wordpress"}}},
            ]
        },
        "endpoints": {
            "items": [
                {"metadata": {"name": "mariadb"}, "subsets": [{"addresses": [{"ip": "10.0.0.2"}]}]},
                {
                    "metadata": {"name": "wordpress"},
                    "subsets": [{"addresses": [{"ip": "10.0.0.3"}]}],
                },
            ]
        },
        "roles": {"items": []},
        "rolebindings": {"items": []},
        "clusterroles": {"items": []},
        "clusterrolebindings": {"items": []},
        "networkpolicies.networking.k8s.io": {
            "items": [
                {
                    "metadata": {"name": "wp-isolate"},
                    "spec": {
                        "podSelector": {},
                        "policyTypes": ["Ingress", "Egress"],
                        "ingress": [
                            {"from": [{"podSelector": {"matchLabels": {"app": "wordpress"}}}]}
                        ],
                    },
                }
            ]
        },
    }

    def run_k8s(
        cmd: list[str], stdin_text: str | None, _t: int
    ) -> subprocess.CompletedProcess[str]:
        if "get" in cmd:
            res = cmd[cmd.index("get") + 1]
            if "-n" in cmd and cmd[cmd.index("-n") + 1] == "kube-system":
                return _k8s_ok({"items": [{"metadata": {"name": "calico-node-abc"}}]})
            return _k8s_ok(state[res])
        if "ping" in " ".join(cmd):
            return subprocess.CompletedProcess(cmd, 0, "ok", "")
        if stdin_text and "information_schema.tables" in stdin_text:
            return subprocess.CompletedProcess(cmd, 0, "10.11\nwp_options,wp_posts,wp_users\n", "")
        return subprocess.CompletedProcess(cmd, 0, "1\n1\n1735300000\n", "")

    class _OkHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

        def do_GET(self) -> None:  # noqa: N802
            body = (
                json.dumps([{"id": 1, "source_url": "http://localhost/m.txt"}]).encode("utf-8")
                if "wp-json" in self.path
                else b"<html>WordPress OK</html>"
            )
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.delenv("RECOVERYGATE_WORDPRESS_TEST_USER", raising=False)
    monkeypatch.delenv("RECOVERYGATE_WORDPRESS_TEST_PASSWORD", raising=False)

    try:
        rec_client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=run_k8s)
        out = run_drill_validation_suite(
            contract_doc=doc,
            assessment_plan=plan,
            target_namespace="recovery-drill-wp",
            source_namespace="wordpress",
            elapsed_rto_seconds=90,
            rpo_seconds=60,
            recovery_client=rec_client,
            gitea_base_url_override=f"http://127.0.0.1:{port}",
        )
        assert out.decision_outcome.decision == "ACCEPT", out.decision_outcome.explanation
    finally:
        server.shutdown()
        server.server_close()
