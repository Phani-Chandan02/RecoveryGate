"""Application-level WordPress HTTP, authentication, page retrieval, and media validators."""
from __future__ import annotations

import os
from contextlib import nullcontext
from typing import Any

import httpx

from app.contracts.schemas import FunctionalCheckSpec, RecoveryContractDocument
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

WP_ERROR_MARKERS = (
    "error establishing a database connection",
    "fatal error:",
    "wp-admin/install.php",
    "your php installation appears to be missing the mysql extension",
)


def _discover_wordpress_service(
    recovery_client: K8sClusterClient, namespace: str
) -> tuple[str, int] | None:
    services = (recovery_client.get_json("services", namespace=namespace)).get("items") or []
    for svc in services:
        name = str((svc.get("metadata") or {}).get("name", ""))
        ports = (svc.get("spec") or {}).get("ports") or []
        if "wordpress" in name.lower():
            for p in ports:
                port_num = int(p.get("port") or 0)
                if port_num in (80, 8080, 443):
                    return name, port_num
            if ports:
                return name, int(ports[0].get("port") or 80)
    for svc in services:
        name = str((svc.get("metadata") or {}).get("name", ""))
        ports = (svc.get("spec") or {}).get("ports") or []
        for p in ports:
            port_num = int(p.get("port") or 0)
            if port_num in (80, 8080):
                return name, port_num
    return None


def _resolve_wordpress_credentials(params: dict[str, Any]) -> tuple[str, str] | None:
    """Resolve WordPress admin/test credentials strictly from environment variables."""
    user_env = str(params.get("username_env") or "RECOVERYGATE_WORDPRESS_TEST_USER")
    pass_env = str(params.get("password_env") or "RECOVERYGATE_WORDPRESS_TEST_PASSWORD")
    username = os.environ.get(user_env) or str(params.get("username") or "")
    password = os.environ.get(pass_env) or ""
    if username and password:
        return username, password
    return None


def _has_wp_error_banner(body: str) -> str | None:
    lowered = body.lower()
    for marker in WP_ERROR_MARKERS:
        if marker in lowered:
            return marker
    return None


def _get_with_rest_fallback(
    client: httpx.Client, endpoint: str
) -> tuple[httpx.Response, str]:
    """Fetch WordPress endpoint with plain-permalink ?rest_route fallback for /wp-json paths."""
    resp = client.get(endpoint, follow_redirects=True)
    if resp.status_code == 404 and endpoint.startswith("/wp-json/"):
        fallback = "/?rest_route=" + endpoint.removeprefix("/wp-json")
        fb_resp = client.get(fallback, follow_redirects=True)
        if fb_resp.status_code == 200:
            return fb_resp, fallback
    return resp, endpoint


def _run_wp_http_workflow(
    client: httpx.Client,
    fc: FunctionalCheckSpec,
    namespace: str,
) -> ValidatorFinding:
    is_login = fc.id == "admin_login" or (fc.endpoint == "/wp-login.php")
    default_endpoint = "/wp-login.php" if is_login else "/"
    endpoint = fc.endpoint or default_endpoint
    evidence_ref = f"http://{namespace}{endpoint}"

    if is_login:
        creds = _resolve_wordpress_credentials(fc.parameters)
        if creds is None:
            return ValidatorFinding(
                category="functional",
                validator_name=f"{fc.type}:{fc.id}",
                outcome="UNKNOWN",
                mandatory=fc.required,
                failure_code="CREDENTIALS_UNAVAILABLE",
                evidence_ref=evidence_ref,
                explanation=(
                    f"WordPress login check '{fc.id}' requires configured test credentials "
                    "(RECOVERYGATE_WORDPRESS_TEST_USER / RECOVERYGATE_WORDPRESS_TEST_PASSWORD)."
                ),
            )
        try:
            # First visit login form to validate endpoint health & acquire cookie semantics
            form_resp = client.get(endpoint)
            if form_resp.status_code != 200 or "user_login" not in form_resp.text:
                return ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="FAIL",
                    mandatory=fc.required,
                    failure_code="WORDPRESS_LOGIN_FORM_UNAVAILABLE",
                    evidence_ref=evidence_ref,
                    explanation=(
                        f"WordPress login page returned HTTP {form_resp.status_code} "
                        "or lacked login fields."
                    ),
                    findings={"status_code": form_resp.status_code},
                )

            client.cookies.set("wordpress_test_cookie", "WP%20Cookie%20check")
            login_resp = client.post(
                endpoint,
                data={
                    "log": creds[0],
                    "pwd": creds[1],
                    "wp-submit": "Log In",
                    "redirect_to": "/wp-admin/",
                    "testcookie": "1",
                },
                follow_redirects=False,
            )
            has_auth_cookie = any(
                name.startswith("wordpress_logged_in") for name in client.cookies.keys()
            )
            location = str(login_resp.headers.get("location", ""))
            redirected_admin = login_resp.status_code in (302, 303) and "wp-admin" in location
            if not (has_auth_cookie or redirected_admin):
                return ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="FAIL",
                    mandatory=fc.required,
                    failure_code="AUTH_WORKFLOW_FAILED",
                    evidence_ref=evidence_ref,
                    explanation=(
                        f"WordPress admin authentication failed (HTTP {login_resp.status_code})."
                    ),
                    findings={"status_code": login_resp.status_code},
                )

            dash_resp = client.get("/wp-admin/", follow_redirects=True)
            dash_ok = (
                dash_resp.status_code == 200
                and "wp-login.php" not in str(dash_resp.url)
                and _has_wp_error_banner(dash_resp.text) is None
            )
            return ValidatorFinding(
                category="functional",
                validator_name=f"{fc.type}:{fc.id}",
                outcome="PASS" if dash_ok else "FAIL",
                mandatory=fc.required,
                failure_code=None if dash_ok else "WORDPRESS_ADMIN_DASHBOARD_FAILED",
                evidence_ref=evidence_ref,
                explanation=(
                    f"WordPress admin login & dashboard succeeded (HTTP {dash_resp.status_code})."
                    if dash_ok
                    else f"WordPress /wp-admin/ check failed (HTTP {dash_resp.status_code})."
                ),
                findings={
                    "login_status": login_resp.status_code,
                    "dashboard_status": dash_resp.status_code,
                },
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

    try:
        resp, resolved_ep = _get_with_rest_fallback(client, endpoint)
        banner = _has_wp_error_banner(resp.text)
        expected_text = fc.parameters.get("expected_text")
        text_ok = expected_text is None or str(expected_text) in resp.text

        # When verifying page/post content via WP REST JSON, check non-empty posts if configured
        min_posts = fc.parameters.get("expected_min_posts")
        rest_ok = True
        post_count: int | None = None
        if "/wp/v2/" in resolved_ep:
            try:
                payload = resp.json()
                if isinstance(payload, list):
                    post_count = len(payload)
                    if min_posts is not None and post_count < int(min_posts):
                        rest_ok = False
            except ValueError:
                rest_ok = False

        ok = (
            resp.status_code == 200
            and len(resp.text.strip()) > 0
            and banner is None
            and text_ok
            and rest_ok
        )
        fail_code = None
        if banner is not None:
            fail_code = "WORDPRESS_RUNTIME_ERROR_BANNER"
        elif not text_ok:
            fail_code = "EXPECTED_CONTENT_MISSING"
        elif not rest_ok:
            fail_code = "WORDPRESS_POST_API_FAILED"
        elif not ok:
            fail_code = "HTTP_WORKFLOW_FAILED"

        details: dict[str, Any] = {
            "endpoint": resolved_ep,
            "status_code": resp.status_code,
            "bytes": len(resp.content),
        }
        if post_count is not None:
            details["post_count"] = post_count

        return ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="PASS" if ok else "FAIL",
            mandatory=fc.required,
            failure_code=fail_code,
            evidence_ref=evidence_ref,
            explanation=(
                f"WordPress HTTP workflow '{fc.id}' passed ({endpoint} -> HTTP {resp.status_code})."
                if ok
                else f"WordPress HTTP workflow '{fc.id}' failed ({fail_code}, banner={banner})."
            ),
            findings=details,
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


def _run_wp_file_check(
    client: httpx.Client,
    fc: FunctionalCheckSpec,
    namespace: str,
) -> ValidatorFinding:
    """Verify WordPress media / uploaded artifact retrieval via REST media index or endpoint."""
    endpoint = fc.endpoint or "/wp-json/wp/v2/media"
    evidence_ref = f"http://{namespace}{endpoint}"
    try:
        resp, resolved_ep = _get_with_rest_fallback(client, endpoint)
        if resp.status_code != 200:
            return ValidatorFinding(
                category="functional",
                validator_name=f"{fc.type}:{fc.id}",
                outcome="FAIL",
                mandatory=fc.required,
                failure_code="WORDPRESS_MEDIA_CHECK_FAILED",
                evidence_ref=evidence_ref,
                explanation=f"Media endpoint {endpoint} returned HTTP {resp.status_code}.",
                findings={"endpoint": endpoint, "status_code": resp.status_code},
            )

        if "/wp/v2/media" in resolved_ep:
            try:
                items = resp.json()
            except ValueError:
                return ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="FAIL",
                    mandatory=fc.required,
                    failure_code="WORDPRESS_MEDIA_JSON_INVALID",
                    evidence_ref=evidence_ref,
                    explanation="Media REST API returned invalid JSON.",
                )
            if not isinstance(items, list) or not items:
                return ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="UNKNOWN" if not fc.required else "FAIL",
                    mandatory=fc.required,
                    failure_code="NO_MEDIA_ITEMS_FOUND",
                    evidence_ref=evidence_ref,
                    explanation="No uploaded WordPress media items exist to verify retrieval.",
                    findings={"media_count": 0},
                )
            source_url = str(items[0].get("source_url") or "")
            if not source_url:
                return ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="FAIL",
                    mandatory=fc.required,
                    failure_code="MEDIA_SOURCE_URL_MISSING",
                    evidence_ref=evidence_ref,
                    explanation="First WordPress media item lacked source_url.",
                )
            # Fetch relative path against the port-forwarded WordPress base URL
            rel_path = "/" + source_url.split("/", 3)[3] if "://" in source_url else source_url
            asset_resp = client.get(rel_path, follow_redirects=True)
            asset_ok = asset_resp.status_code == 200 and len(asset_resp.content) > 0
            return ValidatorFinding(
                category="functional",
                validator_name=f"{fc.type}:{fc.id}",
                outcome="PASS" if asset_ok else "FAIL",
                mandatory=fc.required,
                failure_code=None if asset_ok else "MEDIA_ASSET_RETRIEVAL_FAILED",
                evidence_ref=f"http://{namespace}{rel_path}",
                explanation=(
                    f"Retrieved WordPress media asset {rel_path} ({len(asset_resp.content)} bytes)."
                    if asset_ok
                    else (
                        f"Failed retrieving media asset {rel_path} "
                        f"(HTTP {asset_resp.status_code})."
                    )
                ),
                findings={
                    "media_count": len(items),
                    "asset_path": rel_path,
                    "status_code": asset_resp.status_code,
                    "bytes": len(asset_resp.content),
                },
            )

        ok = len(resp.content) > 0
        return ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="PASS" if ok else "FAIL",
            mandatory=fc.required,
            failure_code=None if ok else "FILE_OPERATION_FAILED",
            evidence_ref=evidence_ref,
            explanation=f"WordPress file check {endpoint} -> HTTP {resp.status_code}.",
            findings={"status_code": resp.status_code, "bytes": len(resp.content)},
        )
    except httpx.HTTPError as exc:
        return ValidatorFinding(
            category="functional",
            validator_name=f"{fc.type}:{fc.id}",
            outcome="ERROR",
            mandatory=fc.required,
            failure_code="FILE_OPERATION_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )


def validate_wordpress_and_functional_workflows(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
    base_url_override: str | None = None,
) -> list[ValidatorFinding]:
    """Run WordPress homepage, admin login, page retrieval, and media retrieval checks."""
    app_checks = [
        fc
        for fc in contract.functional_checks
        if fc.type in ("http_workflow", "file_operation")
    ]
    if not app_checks:
        return []

    findings: list[ValidatorFinding] = []
    if base_url_override is not None:
        forward_cm: Any = nullcontext(0)
        resolved_base_url: str | None = base_url_override.rstrip("/")
    else:
        try:
            svc_info = _discover_wordpress_service(recovery_client, target_namespace)
        except K8sQueryError as exc:
            svc_info = None
            err_msg = str(exc)
        else:
            err_msg = f"No WordPress HTTP Service found in namespace '{target_namespace}'."

        if svc_info is None:
            for fc in app_checks:
                findings.append(
                    ValidatorFinding(
                        category="functional",
                        validator_name=f"{fc.type}:{fc.id}",
                        outcome="FAIL",
                        mandatory=fc.required,
                        failure_code="WORDPRESS_SERVICE_UNAVAILABLE",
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
                for fc in app_checks:
                    if fc.type == "http_workflow":
                        findings.append(_run_wp_http_workflow(client, fc, target_namespace))
                    elif fc.type == "file_operation":
                        findings.append(_run_wp_file_check(client, fc, target_namespace))
    except K8sQueryError as exc:
        for fc in app_checks:
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="ERROR",
                    mandatory=fc.required,
                    failure_code="WORDPRESS_PROBE_ERROR",
                    evidence_ref=f"k8s://{target_namespace}/wordpress",
                    explanation=str(exc),
                )
            )
    return findings
