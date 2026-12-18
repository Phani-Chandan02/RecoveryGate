"""Unit tests for dual-layer blast radius analysis, taint propagation, and recovery planning."""
from __future__ import annotations

import json
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from app.models.application import Application, ApplicationComponent, ComponentDependency
from app.models.contract import ContractVersion, RecoveryContract
from app.models.recovery import RecoveryPoint
from app.planning.blast_radius import analyze_blast_radius, classify_recovery_points
from app.planning.dependency_graph import DependencyCycleError
from app.planning.recovery_planner import generate_recovery_plan
from app.validation.base import K8sClusterClient


def _k8s_resp(obj: dict[str, Any]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["kubectl"], 0, json.dumps(obj), "")


def _build_gitea_and_sibling_universe() -> tuple[
    list[Application],
    list[ComponentDependency],
    list[RecoveryPoint],
    list[RecoveryContract],
    dict[str, ApplicationComponent],
]:
    now = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)

    app_gitea = Application(
        id=uuid.uuid4(),
        name="gitea-platform",
        criticality="critical",
        source_namespace="gitea",
        created_at=now,
    )
    comp_pg = ApplicationComponent(
        id=uuid.uuid4(),
        application_id=app_gitea.id,
        name="gitea-postgresql",
        component_type="database",
        criticality="critical",
        namespace="gitea",
    )
    comp_web = ApplicationComponent(
        id=uuid.uuid4(),
        application_id=app_gitea.id,
        name="gitea",
        component_type="application",
        criticality="high",
        namespace="gitea",
    )
    app_gitea.components = [comp_web, comp_pg]  # intentionally put dependent first

    app_docs = Application(
        id=uuid.uuid4(),
        name="docs-portal",
        criticality="low",
        source_namespace="docs",
        created_at=now,
    )
    comp_docs = ApplicationComponent(
        id=uuid.uuid4(),
        application_id=app_docs.id,
        name="docs-web",
        component_type="application",
        criticality="low",
        namespace="docs",
    )
    app_docs.components = [comp_docs]

    # Gitea DEPENDS_ON PostgreSQL
    dep_func = ComponentDependency(
        id=uuid.uuid4(),
        from_component_id=comp_web.id,
        to_component_id=comp_pg.id,
        dependency_type="DEPENDS_ON",
        confidence="CONFIGURATION_DERIVED",
        evidence_metadata={"source": "contract"},
    )
    # Gitea shares volume or has trust path toward sibling/db
    dep_trust = ComponentDependency(
        id=uuid.uuid4(),
        from_component_id=comp_web.id,
        to_component_id=comp_pg.id,
        dependency_type="CREDENTIAL_FOR",
        confidence="CONFIGURATION_DERIVED",
        evidence_metadata={"secret": "gitea-postgresql"},
    )

    rp_pre_accept = RecoveryPoint(
        id=uuid.uuid4(),
        application_id=app_gitea.id,
        provider="velero",
        backup_name="gitea-clean-01",
        storage_location="default",
        backup_created_at=now - timedelta(hours=3),
        status="Completed",
        taint_status="UNKNOWN",
        last_drill_decision="ACCEPT",
    )
    rp_post_tainted = RecoveryPoint(
        id=uuid.uuid4(),
        application_id=app_gitea.id,
        provider="velero",
        backup_name="gitea-post-02",
        storage_location="default",
        backup_created_at=now - timedelta(minutes=20),
        status="Completed",
        taint_status="UNKNOWN",
        last_drill_decision="ACCEPT",
    )
    rp_docs = RecoveryPoint(
        id=uuid.uuid4(),
        application_id=app_docs.id,
        provider="velero",
        backup_name="docs-clean-01",
        storage_location="default",
        backup_created_at=now - timedelta(hours=4),
        status="Completed",
        taint_status="UNKNOWN",
        last_drill_decision="MANUAL_REVIEW",
    )

    contract_gitea = RecoveryContract(
        id=uuid.uuid4(),
        application_id=app_gitea.id,
        name="gitea-contract",
        status="active",
        active_version=1,
    )
    contract_gitea.versions = [
        ContractVersion(
            id=uuid.uuid4(),
            contract_id=contract_gitea.id,
            version_number=1,
            schema_version="1.0",
            raw_yaml="contract_version: '1.0'",
            content={"recovery_objectives": {"rto_seconds": 300, "rpo_seconds": 300}},
            content_hash="sha256:abc",
        )
    ]

    comps = {"pg": comp_pg, "gitea": comp_web, "docs": comp_docs}
    return (
        [app_gitea, app_docs],
        [dep_func, dep_trust],
        [rp_pre_accept, rp_post_tainted, rp_docs],
        [contract_gitea],
        comps,
    )


def test_dual_layer_blast_radius_taint_and_planner_ordering(tmp_path: Path) -> None:
    kc = tmp_path / "src.yaml"
    kc.write_text("k", encoding="utf-8")

    apps, deps, rps, contracts, comps = _build_gitea_and_sibling_universe()
    compromise_start = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)

    k8s_state: dict[str, Any] = {
        ("pods", "gitea"): {
            "items": [
                {
                    "metadata": {"name": "gitea-0", "labels": {"app": "gitea"}},
                    "spec": {
                        "serviceAccountName": "gitea-sa",
                        "volumes": [
                            {"name": "data", "persistentVolumeClaim": {"claimName": "shared-pvc"}},
                            {"name": "sec", "secret": {"secretName": "gitea-postgresql"}},
                        ],
                        "containers": [{"name": "gitea", "env": []}],
                    },
                },
                {
                    "metadata": {
                        "name": "gitea-postgresql-0",
                        "labels": {"app.kubernetes.io/name": "gitea-postgresql"},
                    },
                    "spec": {
                        "serviceAccountName": "default",
                        "volumes": [
                            {"name": "data", "persistentVolumeClaim": {"claimName": "shared-pvc"}}
                        ],
                        "containers": [{"name": "postgresql", "env": []}],
                    },
                },
            ]
        },
        ("services", "gitea"): {
            "items": [
                {"metadata": {"name": "gitea-postgresql"}},
                {"metadata": {"name": "gitea-http"}},
            ]
        },
        ("rolebindings", "gitea"): {
            "items": [
                {
                    "metadata": {"name": "gitea-rb"},
                    "subjects": [{"kind": "ServiceAccount", "name": "gitea-sa"}],
                    "roleRef": {"kind": "Role", "name": "gitea-role"},
                }
            ]
        },
        ("pods", "docs"): {"items": []},
        ("services", "docs"): {"items": []},
        ("rolebindings", "docs"): {"items": []},
        ("clusterrolebindings", None): {"items": []},
    }

    def runner(cmd: list[str], _stdin: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        ns = cmd[cmd.index("-n") + 1] if "-n" in cmd else None
        return _k8s_resp(k8s_state[(res, ns)])

    src_client = K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=runner)

    # Mark gitea web component compromised -> should discover secret, shared PVC, RBAC, and DB path
    blast = analyze_blast_radius(
        applications=apps,
        dependencies=deps,
        recovery_points=rps,
        compromised_component_statuses={comps["gitea"].id: "compromised"},
        earliest_compromise_at=compromise_start,
        timing_confidence="ESTIMATED",
        source_k8s_client=src_client,
    )
    assert blast.graph_snapshot_hash.startswith("sha256:")
    assert any(s["secret_name"] == "gitea-postgresql" for s in blast.secrets_to_rotate)
    assert any(v["pvc_name"] == "shared-pvc" for v in blast.shared_volumes)
    assert any(sa["role"] == "Role/gitea-role" for sa in blast.service_account_findings)
    assert all(
        p.path_nature == "CONFIGURATION_DERIVED_EXPOSURE" for p in blast.exposure_paths
    )
    assert "do not constitute confirmed attacker movement" in blast.disclaimer.lower()

    # Taint rules: pre-incident -> PRE_INCIDENT_CANDIDATE, post-incident -> TAINTED_CANDIDATE
    by_bkp = {t.backup_name: t for t in blast.recovery_point_classifications}
    assert by_bkp["gitea-clean-01"].taint_status == "PRE_INCIDENT_CANDIDATE"
    assert by_bkp["gitea-post-02"].taint_status == "TAINTED_CANDIDATE"
    assert "not automatically classified as infected" in by_bkp["gitea-post-02"].reason.lower()

    plan = generate_recovery_plan(
        applications=apps,
        dependencies=deps,
        recovery_points=rps,
        contracts=contracts,
        compromised_component_statuses={comps["gitea"].id: "compromised"},
        blast_radius=blast,
    )
    assert len(plan.quarantine_actions) >= 1
    assert len(plan.credential_rotations) >= 1

    restore_steps = [
        s for s in plan.ordered_steps if s["phase"] in ("restore", "clean_room_restore")
    ]
    restore_names = [s["component_name"] for s in restore_steps]
    # Gitea DEPENDS_ON PostgreSQL -> gitea-postgresql MUST come before gitea!
    assert restore_names.index("gitea-postgresql") < restore_names.index("gitea")
    # Every restore step selects PRE_INCIDENT_CANDIDATE backup and includes explanation
    gitea_step = next(s for s in restore_steps if s["component_name"] == "gitea")
    assert gitea_step["recommended_backup_name"] == "gitea-clean-01"
    assert gitea_step["recovery_point_taint"] == "PRE_INCIDENT_CANDIDATE"
    assert gitea_step["clean_room_validation_required"] is True
    assert "gitea-postgresql" in gitea_step["reason"]


def test_taint_unknown_timing_and_cycle_rejection() -> None:
    apps, deps, rps, contracts, comps = _build_gitea_and_sibling_universe()

    # Preserves APPROVED_FOR_RECOVERY and sets INVESTIGATION_REQUIRED when timing is UNKNOWN
    rps[1].taint_status = "APPROVED_FOR_RECOVERY"
    taints = classify_recovery_points(
        rps,
        earliest_compromise_at=None,
        timing_confidence="UNKNOWN",
        impacted_application_ids={apps[0].id},
    )
    by_bkp = {t.backup_name: t.taint_status for t in taints}
    assert by_bkp["gitea-post-02"] == "APPROVED_FOR_RECOVERY"
    assert by_bkp["gitea-clean-01"] == "INVESTIGATION_REQUIRED"

    # Downstream functional impact when PostgreSQL is compromised
    blast_pg = analyze_blast_radius(
        applications=apps,
        dependencies=deps,
        recovery_points=rps,
        compromised_component_statuses={comps["pg"].id: "compromised"},
        earliest_compromise_at=datetime(2026, 12, 18, 10, 0, tzinfo=UTC),
        timing_confidence="CONFIRMED",
    )
    downstream_names = [d["component_name"] for d in blast_pg.downstream_impacted_components]
    assert "gitea" in downstream_names

    # Cycle in DEPENDS_ON must raise DependencyCycleError in planner
    bad_cycle_edge = ComponentDependency(
        id=uuid.uuid4(),
        from_component_id=comps["pg"].id,
        to_component_id=comps["gitea"].id,
        dependency_type="DEPENDS_ON",
        confidence="CONFIGURATION_DERIVED",
        evidence_metadata={},
    )
    with pytest.raises(DependencyCycleError):
        generate_recovery_plan(
            applications=apps,
            dependencies=[*deps, bad_cycle_edge],
            recovery_points=rps,
            contracts=contracts,
            compromised_component_statuses={comps["pg"].id: "compromised"},
            blast_radius=blast_pg,
        )
