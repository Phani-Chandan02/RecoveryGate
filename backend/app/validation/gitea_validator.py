"""Application-level Gitea functional, authentication, and Git clone integrity validators."""
from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess  # noqa: S404  # nosec B404
import tempfile
from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import httpx

from app.contracts.schemas import FunctionalCheckSpec, RecoveryContractDocument
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

GitRunner = Callable[[list[str], int], subprocess.CompletedProcess[str]]
CSRF_RE = re.compile(r'name="_csrf"\s+value="([^"]+)"')


def default_git_runner(
    cmd: list[str], timeout_seconds: int = 60
) -> subprocess.CompletedProcess[str]:
    """Execute parameterized git command safely without shell interpolation."""
    return subprocess.run(  # nosec B603
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        shell=False,  # noqa: S603
        check=False,
    )


def _discover_gitea_service(
    recovery_client: K8sClusterClient, namespace: str
) -> tuple[str, int] | None:
    services = (recovery_client.get_json("services", namespace=namespace)).get("items") or []
    for svc in services:
        name = str((svc.get("metadata") or {}).get("name", ""))
        ports = (svc.get("spec") or {}).get("ports") or []
        for p in ports:
            port_num = int(p.get("port") or 0)
            if port_num in (3000, 80, 8080) and "gitea" in name.lower():
                return name, port_num
    for svc in services:
        name = str((svc.get("metadata") or {}).get("name", ""))
        ports = (svc.get("spec") or {}).get("ports") or []
        for p in ports:
            if int(p.get("port") or 0) == 3000:
                return name, 3000
    return None


def _resolve_test_credentials(params: dict[str, Any]) -> tuple[str, str] | None:
    """Resolve test credentials strictly from environment variables (never store in findings)."""
    user_env = str(params.get("username_env") or "RECOVERYGATE_GITEA_TEST_USER")
    pass_env = str(params.get("password_env") or "RECOVERYGATE_GITEA_TEST_PASSWORD")
    username = os.environ.get(user_env) or str(params.get("username") or "")
    password = os.environ.get(pass_env) or ""
    if username and password:
        return username, password
    return None


def _run_http_workflow(
    client: httpx.Client,
    fc: FunctionalCheckSpec,
    namespace: str,
) -> ValidatorFinding:
    endpoint = fc.endpoint or "/api/v1/user"
    evidence_ref = f"http://{namespace}{endpoint}"
    creds = _resolve_test_credentials(fc.parameters)
    auth_required = bool(fc.parameters.get("require_auth", "user" in endpoint))

    if auth_required and creds is None:
        return ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="UNKNOWN",
            mandatory=fc.required,
            failure_code="CREDENTIALS_UNAVAILABLE",
            evidence_ref=evidence_ref,
            explanation=(
                f"Authenticated workflow '{fc.id}' requires configured test credentials "
                "(RECOVERYGATE_GITEA_TEST_USER / RECOVERYGATE_GITEA_TEST_PASSWORD)."
            ),
        )

    try:
        if endpoint == "/user/login" and creds is not None:
            page = client.get("/user/login")
            match = CSRF_RE.search(page.text)
            if not match:
                return ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="FAIL",
                    mandatory=fc.required,
                    failure_code="GITEA_LOGIN_CSRF_MISSING",
                    evidence_ref=evidence_ref,
                    explanation="Gitea login form did not expose CSRF token.",
                )
            login_resp = client.post(
                "/user/login",
                data={"user_name": creds[0], "password": creds[1], "_csrf": match.group(1)},
                follow_redirects=False,
            )
            ok = login_resp.status_code in (200, 302, 303) and "/user/login" not in str(
                login_resp.headers.get("location", "")
            )
            return ValidatorFinding(
                category="functional",
                validator_name=f"{fc.type}:{fc.id}",
                outcome="PASS" if ok else "FAIL",
                mandatory=fc.required,
                failure_code=None if ok else "AUTH_WORKFLOW_FAILED",
                evidence_ref=evidence_ref,
                explanation=(
                    f"Gitea web form login succeeded (HTTP {login_resp.status_code})."
                    if ok
                    else f"Gitea web form login failed (HTTP {login_resp.status_code})."
                ),
                findings={"status_code": login_resp.status_code},
            )

        resp = (
            client.get(endpoint, auth=creds) if creds is not None else client.get(endpoint)
        )
        ok = resp.status_code == 200
        return ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="PASS" if ok else "FAIL",
            mandatory=fc.required,
            failure_code=None if ok else "HTTP_WORKFLOW_FAILED",
            evidence_ref=evidence_ref,
            explanation=(
                f"HTTP workflow '{fc.id}' passed ({endpoint} -> HTTP {resp.status_code})."
                if ok
                else f"HTTP workflow '{fc.id}' returned HTTP {resp.status_code}."
            ),
            findings={"endpoint": endpoint, "status_code": resp.status_code},
        )
    except httpx.HTTPError as exc:
        return ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="ERROR",
            mandatory=fc.required,
            failure_code="HTTP_CONNECTION_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )


def _fetch_repositories(
    client: httpx.Client,
    creds: tuple[str, str] | None,
) -> tuple[list[dict[str, Any]], int]:
    resp = client.get(
        "/api/v1/repos/search",
        auth=creds if creds is not None else httpx.USE_CLIENT_DEFAULT,
    )
    if resp.status_code != 200:
        return [], resp.status_code
    payload = resp.json()
    data = payload.get("data") if isinstance(payload, dict) else []
    return (list(data) if isinstance(data, list) else []), resp.status_code


def _run_git_clone_check(
    base_url: str,
    fc: FunctionalCheckSpec,
    repos: list[dict[str, Any]],
    namespace: str,
    git_runner: GitRunner,
) -> tuple[ValidatorFinding, dict[str, Any]]:
    evidence_ref = f"git://{namespace}/{fc.id}"
    target_repo = str(fc.parameters.get("repo") or "")
    if not target_repo and repos:
        non_empty = [r for r in repos if not r.get("empty")] or repos
        target_repo = str(non_empty[0].get("full_name") or "")

    if not target_repo:
        finding = ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="FAIL",
            mandatory=fc.required,
            failure_code="NO_REPOSITORY_TO_CLONE",
            evidence_ref=evidence_ref,
            explanation="No repository discovered on restored Gitea instance for git clone.",
        )
        return finding, {}

    clone_url = f"{base_url.rstrip('/')}/{target_repo}.git"
    creds = _resolve_test_credentials(fc.parameters)
    extra_args: list[str] = []
    if creds is not None:
        token = base64.b64encode(f"{creds[0]}:{creds[1]}".encode()).decode("ascii")
        extra_args.extend(["-c", f"http.extraHeader=Authorization: Basic {token}"])

    tmp_dir = Path(tempfile.mkdtemp(prefix="rg-git-check-"))
    clone_dest = tmp_dir / "repo"
    try:
        clone_res = git_runner(
            ["git", *extra_args, "clone", "--quiet", clone_url, str(clone_dest)],
            60,
        )
        if clone_res.returncode != 0:
            err = clone_res.stderr.strip() or clone_res.stdout.strip()
            finding = ValidatorFinding(
                category="functional",
                validator_name=f"{fc.type}:{fc.id}",
                outcome="FAIL",
                mandatory=fc.required,
                failure_code="GIT_CLONE_FAILED",
                evidence_ref=evidence_ref,
                explanation=f"git clone failed for {target_repo}: {err}",
                findings={"repo": target_repo},
            )
            return finding, {"repo": target_repo, "clone_ok": False}

        fsck_res = git_runner(["git", "-C", str(clone_dest), "fsck", "--full"], 60)
        rev_res = git_runner(["git", "-C", str(clone_dest), "rev-parse", "HEAD"], 30)
        head_sha = rev_res.stdout.strip() if rev_res.returncode == 0 else ""

        expected_file = fc.parameters.get("expected_file")
        file_ok = True
        if expected_file:
            file_ok = (clone_dest / str(expected_file)).is_file()

        expected_sha = fc.parameters.get("expected_commit_sha")
        sha_ok = expected_sha is None or head_sha == str(expected_sha)

        fsck_ok = fsck_res.returncode == 0
        all_ok = fsck_ok and bool(head_sha) and file_ok and sha_ok
        fail_code = None
        if not fsck_ok:
            fail_code = "GIT_FSCK_FAILED"
        elif not file_ok:
            fail_code = "EXPECTED_REPO_FILE_MISSING"
        elif not sha_ok:
            fail_code = "COMMIT_SHA_MISMATCH"
        elif not head_sha:
            fail_code = "EMPTY_REPOSITORY_HEAD"

        details = {
            "repo": target_repo,
            "clone_ok": True,
            "fsck_ok": fsck_ok,
            "head_sha": head_sha,
            "expected_file_present": file_ok,
        }
        finding = ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="PASS" if all_ok else "FAIL",
            mandatory=fc.required,
            failure_code=fail_code,
            evidence_ref=evidence_ref,
            explanation=(
                f"Cloned and fsck-verified {target_repo} (HEAD {head_sha[:12]})."
                if all_ok
                else f"Repository verification failed for {target_repo} ({fail_code})."
            ),
            findings=details,
        )
        return finding, details
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        finding = ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="ERROR",
            mandatory=fc.required,
            failure_code="GIT_EXEC_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )
        return finding, {}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def validate_gitea_and_functional_workflows(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
    base_url_override: str | None = None,
    git_runner: GitRunner | None = None,
) -> list[ValidatorFinding]:
    """Run Gitea HTTP health/auth, repository inventory, and real git clone/fsck checks."""
    app_checks = [
        fc
        for fc in contract.functional_checks
        if fc.type in ("http_workflow", "repository_validation", "git_operation", "file_operation")
    ]
    needs_gitea = bool(app_checks) or contract.data_integrity.repository_integrity
    if not needs_gitea:
        return []

    active_git = git_runner or default_git_runner
    findings: list[ValidatorFinding] = []

    if base_url_override is not None:
        forward_cm: Any = nullcontext(0)
        resolved_base_url: str | None = base_url_override.rstrip("/")
    else:
        try:
            svc_info = _discover_gitea_service(recovery_client, target_namespace)
        except K8sQueryError as exc:
            svc_info = None
            err_msg = str(exc)
        else:
            err_msg = f"No Gitea HTTP Service found in namespace '{target_namespace}'."

        if svc_info is None:
            for fc in app_checks:
                findings.append(
                    ValidatorFinding(
                        category="functional",
                        validator_name=f"{fc.type}:{fc.id}",
                        outcome="FAIL",
                        mandatory=fc.required,
                        failure_code="GITEA_SERVICE_UNAVAILABLE",
                        evidence_ref=f"k8s://{target_namespace}/services",
                        explanation=err_msg,
                    )
                )
            if contract.data_integrity.repository_integrity:
                findings.append(
                    ValidatorFinding(
                        category="database",
                        validator_name="repository_integrity",
                        outcome="FAIL",
                        mandatory=True,
                        failure_code="GITEA_SERVICE_UNAVAILABLE",
                        evidence_ref=f"k8s://{target_namespace}/services",
                        explanation=err_msg,
                    )
                )
            return findings

        svc_name, svc_port = svc_info
        forward_cm = recovery_client.port_forward(target_namespace, f"svc/{svc_name}", svc_port)
        resolved_base_url = None

    try:
        with forward_cm as local_port:
            base_url = resolved_base_url or f"http://127.0.0.1:{local_port}"
            with httpx.Client(base_url=base_url, timeout=15.0) as client:
                try:
                    health_resp = client.get("/api/healthz")
                    health_ok = health_resp.status_code == 200
                except httpx.HTTPError as exc:
                    raise K8sQueryError(f"Gitea HTTP health check failed: {exc}") from exc

                search_creds = _resolve_test_credentials({})
                repos, repo_status = _fetch_repositories(client, search_creds)
                min_repos = contract.data_integrity.expected_min_repositories or 1
                git_clone_details: list[dict[str, Any]] = []

                for fc in app_checks:
                    if fc.type == "http_workflow":
                        findings.append(_run_http_workflow(client, fc, target_namespace))
                    elif fc.type == "repository_validation":
                        expected_repo = fc.parameters.get("expected_repo")
                        names = [str(r.get("full_name", "")) for r in repos]
                        repo_ok = (
                            repo_status == 200
                            and len(repos) >= min_repos
                            and (expected_repo is None or str(expected_repo) in names)
                        )
                        findings.append(
                            ValidatorFinding(
                                category="functional",
                                validator_name=f"{fc.type}:{fc.id}",
                                outcome="PASS" if repo_ok else "FAIL",
                                mandatory=fc.required,
                                failure_code=None if repo_ok else "REPOSITORY_VALIDATION_FAILED",
                                evidence_ref=f"http://{target_namespace}/api/v1/repos/search",
                                explanation=(
                                    f"Discovered {len(repos)} repository/ies via Gitea API: "
                                    f"{names}."
                                    if repo_ok
                                    else (
                                        f"Repository API check failed "
                                        f"(status={repo_status}, found={len(repos)})."
                                    )
                                ),
                                findings={"status_code": repo_status, "repositories": names},
                            )
                        )
                    elif fc.type == "git_operation":
                        git_finding, details = _run_git_clone_check(
                            base_url, fc, repos, target_namespace, active_git
                        )
                        findings.append(git_finding)
                        if details:
                            git_clone_details.append(details)
                    elif fc.type == "file_operation":
                        endpoint = fc.endpoint or "/api/v1/version"
                        try:
                            file_creds = _resolve_test_credentials(fc.parameters)
                            fresp = client.get(
                                endpoint,
                                auth=(
                                    file_creds
                                    if file_creds is not None
                                    else httpx.USE_CLIENT_DEFAULT
                                ),
                            )
                            ok = fresp.status_code == 200 and len(fresp.content) > 0
                            findings.append(
                                ValidatorFinding(
                                    category="functional",
                                    validator_name=f"{fc.type}:{fc.id}",
                                    outcome="PASS" if ok else "FAIL",
                                    mandatory=fc.required,
                                    failure_code=None if ok else "FILE_OPERATION_FAILED",
                                    evidence_ref=f"http://{target_namespace}{endpoint}",
                                    explanation=(
                                        f"Artifact check {endpoint} -> HTTP {fresp.status_code}."
                                    ),
                                    findings={
                                        "status_code": fresp.status_code,
                                        "bytes": len(fresp.content),
                                    },
                                )
                            )
                        except httpx.HTTPError as exc:
                            findings.append(
                                ValidatorFinding(
                                    category="functional",
                                    validator_name=f"{fc.type}:{fc.id}",
                                    outcome="ERROR",
                                    mandatory=fc.required,
                                    failure_code="FILE_OPERATION_ERROR",
                                    evidence_ref=f"http://{target_namespace}{endpoint}",
                                    explanation=str(exc),
                                )
                            )

                if contract.data_integrity.repository_integrity:
                    git_failed = any(
                        f.category == "functional"
                        and f.validator_name.startswith("git_operation:")
                        and f.outcome != "PASS"
                        for f in findings
                    )
                    repo_ok = (
                        health_ok
                        and repo_status == 200
                        and len(repos) >= min_repos
                        and not git_failed
                    )
                    findings.append(
                        ValidatorFinding(
                            category="database",
                            validator_name="repository_integrity",
                            outcome="PASS" if repo_ok else "FAIL",
                            mandatory=True,
                            failure_code=None if repo_ok else "REPOSITORY_INTEGRITY_FAILED",
                            evidence_ref=f"http://{target_namespace}/api/v1/repos/search",
                            explanation=(
                                f"Gitea health OK, {len(repos)} repository/ies verified."
                                if repo_ok
                                else "Gitea repository integrity assertion failed."
                            ),
                            findings={
                                "health_ok": health_ok,
                                "repo_count": len(repos),
                                "min_required": min_repos,
                                "git_clones": git_clone_details,
                            },
                        )
                    )
    except K8sQueryError as exc:
        for fc in app_checks:
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="ERROR",
                    mandatory=fc.required,
                    failure_code="GITEA_PROBE_ERROR",
                    evidence_ref=f"k8s://{target_namespace}/gitea",
                    explanation=str(exc),
                )
            )
        if contract.data_integrity.repository_integrity:
            findings.append(
                ValidatorFinding(
                    category="database",
                    validator_name="repository_integrity",
                    outcome="ERROR",
                    mandatory=True,
                    failure_code="GITEA_PROBE_ERROR",
                    evidence_ref=f"k8s://{target_namespace}/gitea",
                    explanation=str(exc),
                )
            )

    return findings
