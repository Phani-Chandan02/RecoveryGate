"""PostgreSQL integrity, schema presence, record assertions, and WAL watermark validator."""
from __future__ import annotations

import re
from typing import Any

from app.contracts.schemas import FunctionalCheckSpec, RecoveryContractDocument
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

SAFE_READONLY_SQL_RE = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)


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
