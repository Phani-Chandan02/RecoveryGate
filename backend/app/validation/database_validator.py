"""Database integrity, schema presence, record assertions, and WAL/binlog validators."""
from __future__ import annotations

import re
from typing import Any

from app.contracts.schemas import FunctionalCheckSpec, RecoveryContractDocument
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

SAFE_READONLY_SQL_RE = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)
SAFE_TABLE_PREFIX_RE = re.compile(r"^[A-Za-z0-9_]+$")


def _find_postgres_pod(
    recovery_client: K8sClusterClient, namespace: str
) -> dict[str, Any] | None:
    pods = (recovery_client.get_json("pods", namespace=namespace)).get("items") or []
    for pod in pods:
        meta = pod.get("metadata") or {}
        labels = meta.get("labels") or {}
        name = str(meta.get("name", ""))
        phase = str((pod.get("status") or {}).get("phase", ""))
        is_pg = (
            labels.get("app.kubernetes.io/name") == "postgresql"
            or labels.get("app") == "postgresql"
            or "postgres" in name.lower()
        )
        if is_pg and phase == "Running":
            return dict(pod)
    return None


def _run_psql_stdin(
    recovery_client: K8sClusterClient,
    namespace: str,
    pod_name: str,
    sql_script: str,
    *,
    container: str | None = None,
) -> tuple[int, str, str]:
    """Execute read-only SQL inside the PostgreSQL Pod without reading Secrets outside."""
    shell_cmd = (
        'if [ -n "${POSTGRES_PASSWORD_FILE:-}" ] && [ -r "$POSTGRES_PASSWORD_FILE" ]; '
        'then PGPASSWORD=$(cat "$POSTGRES_PASSWORD_FILE"); '
        'elif [ -n "${POSTGRES_PASSWORD:-}" ]; '
        'then PGPASSWORD="$POSTGRES_PASSWORD"; '
        'elif [ -n "${PGPASSWORD:-}" ]; '
        'then PGPASSWORD="$PGPASSWORD"; fi; '
        'export PGPASSWORD; '
        'exec psql -v ON_ERROR_STOP=1 '
        '-U "${POSTGRES_USER:-postgres}" '
        '-d "${POSTGRES_DATABASE:-${POSTGRES_DB:-postgres}}" '
        "-tA -F '|' "
    )
    res = recovery_client.exec_in_pod(
        namespace,
        pod_name,
        ["sh", "-c", shell_cmd],
        container=container,
        stdin_text=sql_script,
        timeout_seconds=30,
    )
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def _detect_pg_container(pod: dict[str, Any]) -> str | None:
    containers = (pod.get("spec") or {}).get("containers") or []
    for cont in containers:
        cname = str(cont.get("name", ""))
        if "postgres" in cname.lower():
            return cname
    if containers:
        return str(containers[0].get("name", "")) or None
    return None


def _evaluate_custom_db_checks(
    recovery_client: K8sClusterClient,
    namespace: str,
    pod_name: str,
    container: str | None,
    checks: list[FunctionalCheckSpec],
) -> list[ValidatorFinding]:
    findings: list[ValidatorFinding] = []
    for fc in checks:
        sql = str(fc.parameters.get("sql", "")).strip()
        if not sql:
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="UNKNOWN",
                    mandatory=fc.required,
                    failure_code="MISSING_SQL_PARAMETER",
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/postgresql",
                    explanation=f"database_query check '{fc.id}' has no SQL query defined.",
                )
            )
            continue
        if not SAFE_READONLY_SQL_RE.match(sql) or ";" in sql.rstrip(";"):
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="ERROR",
                    mandatory=fc.required,
                    failure_code="UNSAFE_SQL_REJECTED",
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/postgresql",
                    explanation="Only single-statement SELECT/WITH queries are allowed.",
                )
            )
            continue
        try:
            rc, out, err = _run_psql_stdin(
                recovery_client, namespace, pod_name, sql.rstrip(";") + ";\n", container=container
            )
            if rc != 0:
                findings.append(
                    ValidatorFinding(
                        category="functional",
                        validator_name=f"{fc.type}:{fc.id}",
                        outcome="FAIL",
                        mandatory=fc.required,
                        failure_code="DB_QUERY_FAILED",
                        evidence_ref=f"k8s://{namespace}/pod/{pod_name}/postgresql",
                        explanation=f"Database query '{fc.id}' failed: {err}",
                        findings={"stderr": err},
                    )
                )
                continue
            rows = [line for line in out.splitlines() if line.strip()]
            min_rows = fc.parameters.get("expected_min_rows")
            if min_rows is not None and len(rows) < int(min_rows):
                findings.append(
                    ValidatorFinding(
                        category="functional",
                        validator_name=f"{fc.type}:{fc.id}",
                        outcome="FAIL",
                        mandatory=fc.required,
                        failure_code="DB_ROW_ASSERTION_FAILED",
                        evidence_ref=f"k8s://{namespace}/pod/{pod_name}/postgresql",
                        explanation=(
                            f"Query '{fc.id}' returned {len(rows)} row(s), "
                            f"expected >= {min_rows}."
                        ),
                        findings={"row_count": len(rows), "expected_min_rows": min_rows},
                    )
                )
                continue
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="PASS",
                    mandatory=fc.required,
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/postgresql",
                    explanation=f"Database query '{fc.id}' returned {len(rows)} row(s).",
                    findings={"row_count": len(rows)},
                )
            )
        except K8sQueryError as exc:
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="ERROR",
                    mandatory=fc.required,
                    failure_code="DB_PROBE_EXEC_ERROR",
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/postgresql",
                    explanation=str(exc),
                )
            )
    return findings


def validate_postgresql_integrity(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> list[ValidatorFinding]:
    """Verify PostgreSQL startup, schema tables, Gitea/record assertions, and WAL LSN."""
    db_checks = [fc for fc in contract.functional_checks if fc.type == "database_query"]
    if not contract.data_integrity.database_checks and not db_checks:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="SKIPPED_DISABLED",
                mandatory=False,
                evidence_ref=f"k8s://{target_namespace}/postgresql",
                explanation="database_checks disabled in Recovery Contract.",
            )
        ]

    try:
        pod = _find_postgres_pod(recovery_client, target_namespace)
    except K8sQueryError as exc:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="ERROR",
                mandatory=True,
                failure_code="DB_POD_DISCOVERY_ERROR",
                evidence_ref=f"k8s://{target_namespace}/postgresql",
                explanation=str(exc),
            )
        ]

    if pod is None:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="FAIL",
                mandatory=True,
                failure_code="DATABASE_POD_UNAVAILABLE",
                evidence_ref=f"k8s://{target_namespace}/postgresql",
                explanation=f"No Running PostgreSQL Pod found in '{target_namespace}'.",
            )
        ]

    pod_name = str((pod.get("metadata") or {}).get("name", ""))
    container = _detect_pg_container(pod)
    evidence_ref = f"k8s://{target_namespace}/pod/{pod_name}/postgresql"

    try:
        ready_res = recovery_client.exec_in_pod(
            target_namespace,
            pod_name,
            ["sh", "-c", 'pg_isready -U "${POSTGRES_USER:-postgres}"'],
            container=container,
            timeout_seconds=15,
        )
        if ready_res.returncode != 0:
            return [
                ValidatorFinding(
                    category="database",
                    validator_name="database_integrity",
                    outcome="FAIL",
                    mandatory=True,
                    failure_code="DB_NOT_ACCEPTING_CONNECTIONS",
                    evidence_ref=evidence_ref,
                    explanation=f"pg_isready failed in {pod_name}: {ready_res.stderr.strip()}",
                )
            ]

        sql_tables = (
            "SELECT pg_current_wal_lsn()::text;\n"
            "SELECT string_agg(tablename, ',' ORDER BY tablename) "
            "FROM pg_tables WHERE schemaname = 'public';\n"
        )
        rc, out, err = _run_psql_stdin(
            recovery_client, target_namespace, pod_name, sql_tables, container=container
        )
        if rc != 0:
            lowered = err.lower()
            is_auth_missing = (
                "fe_sendauth" in lowered or "password authentication failed" in lowered
            )
            return [
                ValidatorFinding(
                    category="database",
                    validator_name="database_integrity",
                    outcome="UNKNOWN" if is_auth_missing else "FAIL",
                    mandatory=True,
                    failure_code="DB_CREDENTIALS_UNAVAILABLE"
                    if is_auth_missing
                    else "DB_INTEGRITY_FAILED",
                    evidence_ref=evidence_ref,
                    explanation=f"PostgreSQL integrity probe error: {err or 'non-zero exit'}",
                    findings={"stderr": err},
                )
            ]

        lines = [line.strip() for line in out.splitlines()]
        wal_lsn = lines[0] if len(lines) > 0 else ""
        tables_raw = lines[1] if len(lines) > 1 else ""
        tables = [t for t in tables_raw.split(",") if t]
        if not tables:
            return [
                ValidatorFinding(
                    category="database",
                    validator_name="database_integrity",
                    outcome="FAIL",
                    mandatory=True,
                    failure_code="MISSING_DATABASE_TABLES",
                    evidence_ref=evidence_ref,
                    explanation="Database started, but 'public' schema has 0 tables.",
                    findings={"wal_lsn": wal_lsn, "tables": []},
                )
            ]

        findings_data: dict[str, Any] = {
            "pod": pod_name,
            "wal_lsn": wal_lsn,
            "tables_count": len(tables),
            "tables_sample": tables[:15],
        }

        if "user" in tables and "repository" in tables:
            gitea_sql = (
                'SELECT count(*) FROM public."user";\n'
                "SELECT count(*) FROM public.repository;\n"
                "SELECT coalesce(max(updated_unix), 0) FROM public.repository;\n"
            )
            grc, gout, gerr = _run_psql_stdin(
                recovery_client, target_namespace, pod_name, gitea_sql, container=container
            )
            if grc != 0:
                return [
                    ValidatorFinding(
                        category="database",
                        validator_name="database_integrity",
                        outcome="FAIL",
                        mandatory=True,
                        failure_code="DB_GITEA_STATE_QUERY_FAILED",
                        evidence_ref=evidence_ref,
                        explanation=f"Failed querying Gitea schema assertions: {gerr}",
                    )
                ]
            glines = [ln.strip() for ln in gout.splitlines()]
            user_count = int(glines[0]) if len(glines) > 0 and glines[0] else 0
            repo_count = int(glines[1]) if len(glines) > 1 and glines[1] else 0
            latest_repo_unix = int(glines[2]) if len(glines) > 2 and glines[2] else 0
            findings_data.update(
                {
                    "gitea_user_count": user_count,
                    "gitea_repository_count": repo_count,
                    "latest_repository_updated_unix": latest_repo_unix,
                }
            )
            min_repos = contract.data_integrity.expected_min_repositories
            if min_repos is not None and repo_count < min_repos:
                return [
                    ValidatorFinding(
                        category="database",
                        validator_name="database_integrity",
                        outcome="FAIL",
                        mandatory=True,
                        failure_code="REPO_COUNT_BELOW_MINIMUM",
                        evidence_ref=evidence_ref,
                        explanation=(
                            f"Restored Gitea DB has {repo_count} repository row(s), "
                            f"minimum required is {min_repos}."
                        ),
                        findings=findings_data,
                    )
                ]

        results = [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="PASS",
                mandatory=True,
                evidence_ref=evidence_ref,
                explanation=(
                    f"PostgreSQL ready in {pod_name} with {len(tables)} public table(s) "
                    f"(WAL LSN {wal_lsn})."
                ),
                findings=findings_data,
            )
        ]
        results.extend(
            _evaluate_custom_db_checks(
                recovery_client, target_namespace, pod_name, container, db_checks
            )
        )
        return results

    except K8sQueryError as exc:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="ERROR",
                mandatory=True,
                failure_code="DB_PROBE_EXEC_ERROR",
                evidence_ref=evidence_ref,
                explanation=str(exc),
            )
        ]


def _find_mariadb_pod(
    recovery_client: K8sClusterClient, namespace: str
) -> dict[str, Any] | None:
    pods = (recovery_client.get_json("pods", namespace=namespace)).get("items") or []
    for pod in pods:
        meta = pod.get("metadata") or {}
        labels = meta.get("labels") or {}
        name = str(meta.get("name", ""))
        phase = str((pod.get("status") or {}).get("phase", ""))
        app_label = str(labels.get("app.kubernetes.io/name") or labels.get("app") or "").lower()
        is_maria = (
            app_label in {"mariadb", "mysql"}
            or "mariadb" in name.lower()
            or "mysql" in name.lower()
        )
        if is_maria and phase == "Running":
            return dict(pod)
    return None


def _detect_mariadb_container(pod: dict[str, Any]) -> str | None:
    containers = (pod.get("spec") or {}).get("containers") or []
    for cont in containers:
        cname = str(cont.get("name", ""))
        if "mariadb" in cname.lower() or "mysql" in cname.lower():
            return cname
    if containers:
        return str(containers[0].get("name", "")) or None
    return None


_MARIADB_AUTH_PREFIX = (
    'DB_PASS=""; '
    'for fvar in MARIADB_ROOT_PASSWORD_FILE MYSQL_ROOT_PASSWORD_FILE '
    'MARIADB_PASSWORD_FILE MYSQL_PASSWORD_FILE; do '
    'eval "fpath=\\${$fvar:-}"; '
    'if [ -n "$fpath" ] && [ -r "$fpath" ]; then DB_PASS=$(cat "$fpath"); break; fi; '
    'done; '
    'if [ -z "$DB_PASS" ]; then '
    'DB_PASS="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-'
    '${MARIADB_PASSWORD:-${MYSQL_PASSWORD:-}}}}"; fi; '
    'if [ -n "${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-'
    '${MARIADB_ROOT_PASSWORD_FILE:-${MYSQL_ROOT_PASSWORD_FILE:-}}}}" ]; '
    'then DB_USER="root"; '
    'else DB_USER="${MARIADB_USER:-${MYSQL_USER:-wordpress}}"; fi; '
    'DB_NAME="${MARIADB_DATABASE:-${MYSQL_DATABASE:-wordpress}}"; '
    'export MYSQL_PWD="$DB_PASS"; '
)


def _run_mariadb_stdin(
    recovery_client: K8sClusterClient,
    namespace: str,
    pod_name: str,
    sql_script: str,
    *,
    container: str | None = None,
) -> tuple[int, str, str]:
    """Execute read-only SQL inside the MariaDB Pod using in-pod env credentials."""
    shell_cmd = (
        _MARIADB_AUTH_PREFIX
        + 'DB_CLI=$(command -v mariadb || command -v mysql); '
        + 'exec "$DB_CLI" -h 127.0.0.1 -u "$DB_USER" -D "$DB_NAME" '
        + "--batch --raw --skip-column-names"
    )
    res = recovery_client.exec_in_pod(
        namespace,
        pod_name,
        ["sh", "-c", shell_cmd],
        container=container,
        stdin_text=sql_script,
        timeout_seconds=30,
    )
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def _evaluate_custom_mariadb_checks(
    recovery_client: K8sClusterClient,
    namespace: str,
    pod_name: str,
    container: str | None,
    checks: list[FunctionalCheckSpec],
) -> list[ValidatorFinding]:
    findings: list[ValidatorFinding] = []
    for fc in checks:
        sql = str(fc.parameters.get("sql", "")).strip()
        if not sql:
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="UNKNOWN",
                    mandatory=fc.required,
                    failure_code="MISSING_SQL_PARAMETER",
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/mariadb",
                    explanation=f"database_query check '{fc.id}' has no SQL query defined.",
                )
            )
            continue
        if not SAFE_READONLY_SQL_RE.match(sql) or ";" in sql.rstrip(";"):
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="ERROR",
                    mandatory=fc.required,
                    failure_code="UNSAFE_SQL_REJECTED",
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/mariadb",
                    explanation="Only single-statement SELECT/WITH queries are allowed.",
                )
            )
            continue
        try:
            rc, out, err = _run_mariadb_stdin(
                recovery_client, namespace, pod_name, sql.rstrip(";") + ";\n", container=container
            )
            if rc != 0:
                findings.append(
                    ValidatorFinding(
                        category="functional",
                        validator_name=f"{fc.type}:{fc.id}",
                        outcome="FAIL",
                        mandatory=fc.required,
                        failure_code="DB_QUERY_FAILED",
                        evidence_ref=f"k8s://{namespace}/pod/{pod_name}/mariadb",
                        explanation=f"Database query '{fc.id}' failed: {err}",
                        findings={"stderr": err},
                    )
                )
                continue
            rows = [line for line in out.splitlines() if line.strip()]
            min_rows = fc.parameters.get("expected_min_rows")
            if min_rows is not None and len(rows) < int(min_rows):
                findings.append(
                    ValidatorFinding(
                        category="functional",
                        validator_name=f"{fc.type}:{fc.id}",
                        outcome="FAIL",
                        mandatory=fc.required,
                        failure_code="DB_ROW_ASSERTION_FAILED",
                        evidence_ref=f"k8s://{namespace}/pod/{pod_name}/mariadb",
                        explanation=(
                            f"Query '{fc.id}' returned {len(rows)} row(s), "
                            f"expected >= {min_rows}."
                        ),
                        findings={"row_count": len(rows), "expected_min_rows": min_rows},
                    )
                )
                continue
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="PASS",
                    mandatory=fc.required,
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/mariadb",
                    explanation=f"Database query '{fc.id}' returned {len(rows)} row(s).",
                    findings={"row_count": len(rows)},
                )
            )
        except K8sQueryError as exc:
            findings.append(
                ValidatorFinding(
                    category="functional",
                    validator_name=f"{fc.type}:{fc.id}",
                    outcome="ERROR",
                    mandatory=fc.required,
                    failure_code="DB_PROBE_EXEC_ERROR",
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}/mariadb",
                    explanation=str(exc),
                )
            )
    return findings


def validate_mariadb_integrity(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> list[ValidatorFinding]:
    """Verify MariaDB/MySQL startup, schema tables, WordPress row assertions, and version."""
    db_checks = [fc for fc in contract.functional_checks if fc.type == "database_query"]
    if not contract.data_integrity.database_checks and not db_checks:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="SKIPPED_DISABLED",
                mandatory=False,
                evidence_ref=f"k8s://{target_namespace}/mariadb",
                explanation="database_checks disabled in Recovery Contract.",
            )
        ]

    try:
        pod = _find_mariadb_pod(recovery_client, target_namespace)
    except K8sQueryError as exc:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="ERROR",
                mandatory=True,
                failure_code="DB_POD_DISCOVERY_ERROR",
                evidence_ref=f"k8s://{target_namespace}/mariadb",
                explanation=str(exc),
            )
        ]

    if pod is None:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="FAIL",
                mandatory=True,
                failure_code="DATABASE_POD_UNAVAILABLE",
                evidence_ref=f"k8s://{target_namespace}/mariadb",
                explanation=f"No Running MariaDB/MySQL Pod found in '{target_namespace}'.",
            )
        ]

    pod_name = str((pod.get("metadata") or {}).get("name", ""))
    container = _detect_mariadb_container(pod)
    evidence_ref = f"k8s://{target_namespace}/pod/{pod_name}/mariadb"

    try:
        ping_cmd = (
            _MARIADB_AUTH_PREFIX
            + 'ADMIN_CLI=$(command -v mariadb-admin || command -v mysqladmin); '
            + 'exec "$ADMIN_CLI" -h 127.0.0.1 -u "$DB_USER" ping'
        )
        ready_res = recovery_client.exec_in_pod(
            target_namespace,
            pod_name,
            ["sh", "-c", ping_cmd],
            container=container,
            timeout_seconds=15,
        )
        if ready_res.returncode != 0:
            lowered_ready = (ready_res.stderr or ready_res.stdout).lower()
            is_auth = "access denied" in lowered_ready
            return [
                ValidatorFinding(
                    category="database",
                    validator_name="database_integrity",
                    outcome="UNKNOWN" if is_auth else "FAIL",
                    mandatory=True,
                    failure_code=(
                        "DB_CREDENTIALS_UNAVAILABLE" if is_auth else "DB_NOT_ACCEPTING_CONNECTIONS"
                    ),
                    evidence_ref=evidence_ref,
                    explanation=(
                        f"MariaDB ping failed in {pod_name}: {ready_res.stderr.strip()}"
                    ),
                )
            ]

        sql_tables = (
            "SELECT VERSION();\n"
            "SELECT COALESCE(GROUP_CONCAT(table_name ORDER BY table_name SEPARATOR ','), '') "
            "FROM information_schema.tables WHERE table_schema = DATABASE();\n"
        )
        rc, out, err = _run_mariadb_stdin(
            recovery_client, target_namespace, pod_name, sql_tables, container=container
        )
        if rc != 0:
            lowered = err.lower()
            is_auth_missing = "access denied" in lowered or "using password: no" in lowered
            return [
                ValidatorFinding(
                    category="database",
                    validator_name="database_integrity",
                    outcome="UNKNOWN" if is_auth_missing else "FAIL",
                    mandatory=True,
                    failure_code=(
                        "DB_CREDENTIALS_UNAVAILABLE" if is_auth_missing else "DB_INTEGRITY_FAILED"
                    ),
                    evidence_ref=evidence_ref,
                    explanation=f"MariaDB integrity probe error: {err or 'non-zero exit'}",
                    findings={"stderr": err},
                )
            ]

        lines = [line.strip() for line in out.splitlines()]
        server_version = lines[0] if len(lines) > 0 else ""
        tables_raw = lines[1] if len(lines) > 1 else ""
        tables = [t for t in tables_raw.split(",") if t]
        if not tables:
            return [
                ValidatorFinding(
                    category="database",
                    validator_name="database_integrity",
                    outcome="FAIL",
                    mandatory=True,
                    failure_code="MISSING_DATABASE_TABLES",
                    evidence_ref=evidence_ref,
                    explanation="MariaDB started, but target database schema has 0 tables.",
                    findings={"server_version": server_version, "tables": []},
                )
            ]

        findings_data: dict[str, Any] = {
            "pod": pod_name,
            "engine": "mariadb",
            "server_version": server_version,
            "tables_count": len(tables),
            "tables_sample": tables[:15],
        }

        posts_table = next((t for t in tables if t.endswith("_posts")), None)
        users_table = next((t for t in tables if t.endswith("_users")), None)
        if (
            posts_table
            and users_table
            and SAFE_TABLE_PREFIX_RE.match(posts_table)
            and SAFE_TABLE_PREFIX_RE.match(users_table)
        ):
            if posts_table == "wp_posts" and users_table == "wp_users":
                wp_sql = (
                    "SELECT COUNT(*) FROM wp_users;\n"
                    "SELECT COUNT(*) FROM wp_posts "
                    "WHERE post_status = 'publish' AND post_type IN ('post', 'page');\n"
                    "SELECT COALESCE(MAX(UNIX_TIMESTAMP(post_modified_gmt)), 0) "
                    "FROM wp_posts;\n"
                )
            else:
                q_u = f"SELECT COUNT(*) FROM `{users_table}`;\n"  # noqa: S608  # nosec B608
                q_p = f"SELECT COUNT(*) FROM `{posts_table}` "  # noqa: S608  # nosec B608
                sel_ts = "SELECT COALESCE(MAX(UNIX_TIMESTAMP(post_modified_gmt)), 0)"
                q_t = f"{sel_ts} FROM `{posts_table}`;\n"  # noqa: S608  # nosec B608
                where_pub = "WHERE post_status = 'publish' AND post_type IN ('post', 'page');\n"
                wp_sql = q_u + q_p + where_pub + q_t
            wrc, wout, werr = _run_mariadb_stdin(
                recovery_client, target_namespace, pod_name, wp_sql, container=container
            )
            if wrc != 0:
                return [
                    ValidatorFinding(
                        category="database",
                        validator_name="database_integrity",
                        outcome="FAIL",
                        mandatory=True,
                        failure_code="DB_WORDPRESS_STATE_QUERY_FAILED",
                        evidence_ref=evidence_ref,
                        explanation=f"Failed querying WordPress schema assertions: {werr}",
                    )
                ]
            wlines = [ln.strip() for ln in wout.splitlines()]
            user_count = int(wlines[0]) if len(wlines) > 0 and wlines[0] else 0
            post_count = int(wlines[1]) if len(wlines) > 1 and wlines[1] else 0
            latest_post_unix = int(wlines[2]) if len(wlines) > 2 and wlines[2] else 0
            findings_data.update(
                {
                    "wordpress_user_count": user_count,
                    "wordpress_published_post_count": post_count,
                    "latest_post_modified_unix": latest_post_unix,
                }
            )
            min_posts = contract.data_integrity.expected_min_posts
            if min_posts is not None and post_count < min_posts:
                return [
                    ValidatorFinding(
                        category="database",
                        validator_name="database_integrity",
                        outcome="FAIL",
                        mandatory=True,
                        failure_code="POST_COUNT_BELOW_MINIMUM",
                        evidence_ref=evidence_ref,
                        explanation=(
                            f"Restored WordPress DB has {post_count} published post/page row(s), "
                            f"minimum required is {min_posts}."
                        ),
                        findings=findings_data,
                    )
                ]
        elif contract.data_integrity.expected_min_posts is not None:
            return [
                ValidatorFinding(
                    category="database",
                    validator_name="database_integrity",
                    outcome="FAIL",
                    mandatory=True,
                    failure_code="WORDPRESS_TABLES_MISSING",
                    evidence_ref=evidence_ref,
                    explanation=(
                        "expected_min_posts is configured, but WordPress tables are missing."
                    ),
                    findings=findings_data,
                )
            ]

        results = [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="PASS",
                mandatory=True,
                evidence_ref=evidence_ref,
                explanation=(
                    f"MariaDB ready in {pod_name} ({server_version}) with {len(tables)} table(s)."
                ),
                findings=findings_data,
            )
        ]
        results.extend(
            _evaluate_custom_mariadb_checks(
                recovery_client, target_namespace, pod_name, container, db_checks
            )
        )
        return results

    except K8sQueryError as exc:
        return [
            ValidatorFinding(
                category="database",
                validator_name="database_integrity",
                outcome="ERROR",
                mandatory=True,
                failure_code="DB_PROBE_EXEC_ERROR",
                evidence_ref=evidence_ref,
                explanation=str(exc),
            )
        ]


def validate_database_integrity(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> list[ValidatorFinding]:
    """Dispatch database integrity validation based on contract components or live Pods."""
    db_components = [c for c in contract.components if c.type == "database"]
    db_hints = " ".join(
        f"{c.name} {c.image_reference or ''}".lower() for c in db_components
    )
    if "mariadb" in db_hints or "mysql" in db_hints:
        return validate_mariadb_integrity(
            recovery_client, target_namespace=target_namespace, contract=contract
        )
    if "postgres" in db_hints:
        return validate_postgresql_integrity(
            recovery_client, target_namespace=target_namespace, contract=contract
        )

    try:
        if _find_mariadb_pod(recovery_client, target_namespace) is not None:
            return validate_mariadb_integrity(
                recovery_client, target_namespace=target_namespace, contract=contract
            )
    except K8sQueryError:
        pass
    return validate_postgresql_integrity(
        recovery_client, target_namespace=target_namespace, contract=contract
    )
