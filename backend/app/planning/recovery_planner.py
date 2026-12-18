"""Explainable dependency-aware, quarantine-first recovery planning engine."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

import networkx as nx

from app.models.application import Application, ApplicationComponent, ComponentDependency
from app.models.contract import RecoveryContract
from app.models.recovery import RecoveryPoint
from app.planning.blast_radius import (
    BlastRadiusAnalysis,
    TaintAssessment,
)
from app.planning.dependency_graph import CRITICALITY_RANK, DependencyCycleError

TAINT_PRIORITY: dict[str, int] = {
    "APPROVED_FOR_RECOVERY": 0,
    "PRE_INCIDENT_CANDIDATE": 1,
    "UNKNOWN": 2,
    "INVESTIGATION_REQUIRED": 3,
    "TAINTED_CANDIDATE": 4,
}
DRILL_EVIDENCE_PRIORITY: dict[str | None, int] = {
    "ACCEPT": 0,
    "MANUAL_REVIEW": 1,
    None: 2,
    "REJECT": 3,
}


@dataclass(frozen=True)
class GeneratedRecoveryPlan:
    """Explainable recovery plan output ready for persistence and API rendering."""

    graph_snapshot_hash: str
    ordered_steps: list[dict[str, Any]]
    quarantine_actions: list[dict[str, Any]]
    credential_rotations: list[dict[str, Any]]
    taint_classifications: dict[str, dict[str, Any]]


def _extract_app_objectives(
    contracts: list[RecoveryContract],
) -> dict[uuid.UUID, tuple[int | None, int | None]]:
    """Return latest/active (rto_seconds, rpo_seconds) per application_id from contracts."""
    objectives: dict[uuid.UUID, tuple[int | None, int | None]] = {}
    for contract in contracts:
        if not contract.versions:
            continue
        chosen = next(
            (v for v in contract.versions if contract.active_version == v.version_number),
            contract.versions[-1],
        )
        rec_obj = (chosen.content or {}).get("recovery_objectives") or {}
        rto = rec_obj.get("rto_seconds")
        rpo = rec_obj.get("rpo_seconds")
        objectives[contract.application_id] = (
            int(rto) if rto is not None else None,
            int(rpo) if rpo is not None else None,
        )
    return objectives


def _select_best_recovery_point(
    app_id: uuid.UUID,
    classifications: list[TaintAssessment],
) -> TaintAssessment | None:
    """Pick the highest-assurance candidate recovery point for an application cleanly."""
    candidates = [c for c in classifications if c.application_id == str(app_id)]
    if not candidates:
        return None
    return min(
        candidates,
        key=lambda c: (
            TAINT_PRIORITY.get(c.taint_status, 9),
            DRILL_EVIDENCE_PRIORITY.get(c.last_drill_decision, 9),
            # Prefer newest backup inside identical taint + evidence tier
            -(int(c.backup_created_at[:19].replace("-", "").replace("T", "").replace(":", ""))
              if len(c.backup_created_at) >= 19
              else 0),
        ),
    )


def _compute_priority_breakdown(
    *,
    is_impacted: bool,
    criticality: str,
    rto_seconds: int | None,
    chosen_rp: TaintAssessment | None,
) -> tuple[int, dict[str, int]]:
    """Transparent deterministic scoring (no fabricated probabilities)."""
    impact_score = 40 if is_impacted else 10
    crit_score = {0: 30, 1: 20, 2: 10, 3: 5}.get(CRITICALITY_RANK.get(criticality, 3), 5)
    rto_score = 20 if (rto_seconds is not None and rto_seconds <= 900) else 10 if rto_seconds else 0
    if chosen_rp is None:
        ev_score = 0
    elif chosen_rp.taint_status in ("APPROVED_FOR_RECOVERY", "PRE_INCIDENT_CANDIDATE"):
        ev_score = 15 if chosen_rp.last_drill_decision == "ACCEPT" else 8
    else:
        ev_score = 2
    total = impact_score + crit_score + rto_score + ev_score
    return total, {
        "impact_weight": impact_score,
        "criticality_weight": crit_score,
        "rto_weight": rto_score,
        "evidence_weight": ev_score,
    }


def generate_recovery_plan(
    *,
    applications: list[Application],
    dependencies: list[ComponentDependency],
    recovery_points: list[RecoveryPoint],
    contracts: list[RecoveryContract],
    compromised_component_statuses: dict[uuid.UUID, str],
    blast_radius: BlastRadiusAnalysis,
) -> GeneratedRecoveryPlan:
    """Build an ordered, quarantine-first, explainable recovery plan."""
    _ = recovery_points  # assessments already captured in blast_radius
    app_by_id = {app.id: app for app in applications}
    comp_by_id: dict[uuid.UUID, ApplicationComponent] = {
        comp.id: comp for app in applications for comp in app.components
    }
    objectives_by_app = _extract_app_objectives(contracts)

    # 1. Quarantine actions & exposed credentials before any restoration
    quarantine_actions: list[dict[str, Any]] = []
    for comp_id, comp_status in compromised_component_statuses.items():
        comp = comp_by_id.get(comp_id)
        if comp is None:
            continue
        app_obj = app_by_id[comp.application_id]
        quarantine_actions.append(
            {
                "action": "ISOLATE_AND_PRESERVE_EVIDENCE",
                "target_component_id": str(comp.id),
                "target_component": comp.name,
                "application": app_obj.name,
                "namespace": comp.namespace,
                "compromise_status": comp_status,
                "reason": (
                    f"Component '{comp.name}' is marked '{comp_status}'; isolate workload "
                    "and run clean-room validation before restoring dependents."
                ),
            }
        )

    for vol in blast_radius.shared_volumes:
        quarantine_actions.append(
            {
                "action": "PVC_FORENSIC_REVIEW",
                "pvc_name": vol["pvc_name"],
                "namespace": vol["namespace"],
                "mounted_by": vol["mounted_by"],
                "reason": (
                    f"Shared/mounted PVC '{vol['pvc_name']}' is linked to affected component "
                    f"'{vol['mounted_by']}'; verify integrity before production promotion."
                ),
            }
        )

    credential_rotations = list(blast_radius.secrets_to_rotate)

    # 2. Functional dependency DAG across all components (edge A -> B means A depends on B)
    dep_graph: nx.DiGraph = nx.DiGraph()
    deps_of: dict[uuid.UUID, list[uuid.UUID]] = {cid: [] for cid in comp_by_id}
    for cid in comp_by_id:
        dep_graph.add_node(cid)
    for edge in dependencies:
        if edge.dependency_type != "DEPENDS_ON":
            continue
        if edge.from_component_id in comp_by_id and edge.to_component_id in comp_by_id:
            if edge.from_component_id == edge.to_component_id:
                cname = comp_by_id[edge.from_component_id].name
                raise DependencyCycleError([cname, cname])
            dep_graph.add_edge(edge.from_component_id, edge.to_component_id)
            deps_of[edge.from_component_id].append(edge.to_component_id)

    cycles = [list(c) for c in nx.simple_cycles(dep_graph)]
    if cycles:
        cycle_names = [comp_by_id[cid].name for cid in cycles[0]]
        cycle_names.append(cycle_names[0])
        raise DependencyCycleError(cycle_names)

    # Reverse edges so B -> A means B must recover before A
    restore_graph = dep_graph.reverse(copy=True)
    downstream_ids = {
        uuid.UUID(d["node_id"].split(":", 1)[1])
        for d in blast_radius.downstream_impacted_components
        if d.get("node_id", "").startswith("comp:")
    }
    needed_upstream: set[uuid.UUID] = set()
    for cid in set(compromised_component_statuses) | downstream_ids:
        if cid in dep_graph:
            needed_upstream.update(nx.descendants(dep_graph, cid))
    impacted_set = set(compromised_component_statuses) | downstream_ids | needed_upstream

    best_rp_by_app = {
        app_id: _select_best_recovery_point(app_id, blast_radius.recovery_point_classifications)
        for app_id in app_by_id
    }

    def sort_key(cid: uuid.UUID) -> tuple[int, int, int, int, str]:
        comp = comp_by_id[cid]
        rto, _ = objectives_by_app.get(comp.application_id, (None, None))
        chosen_rp = best_rp_by_app.get(comp.application_id)
        rp_rank = TAINT_PRIORITY.get(chosen_rp.taint_status, 9) if chosen_rp else 9
        return (
            0 if cid in impacted_set else 1,
            CRITICALITY_RANK.get(comp.criticality, 99),
            rto if rto is not None else 999999,
            rp_rank,
            comp.name,
        )

    in_degree: dict[uuid.UUID, int] = dict(restore_graph.in_degree())
    ready = sorted([cid for cid, deg in in_degree.items() if deg == 0], key=sort_key)

    ordered_steps: list[dict[str, Any]] = []
    step_order = 1

    # Add quarantine phase entries first when compromised components exist
    for q in quarantine_actions:
        ordered_steps.append(
            {
                "step_order": step_order,
                "phase": "quarantine",
                "action": q["action"],
                "component_name": q.get("target_component") or q.get("pvc_name"),
                "application_name": q.get("application"),
                "reason": q["reason"],
            }
        )
        step_order += 1

    # Topological restore sequence with full per-step explanation
    while ready:
        cid = ready.pop(0)
        comp = comp_by_id[cid]
        app_obj = app_by_id[comp.application_id]
        rto, rpo = objectives_by_app.get(comp.application_id, (None, None))
        chosen_rp = best_rp_by_app.get(comp.application_id)
        dep_names = sorted(comp_by_id[d].name for d in deps_of.get(cid, []))
        is_compromised = cid in compromised_component_statuses
        is_impacted = cid in impacted_set
        score, score_breakdown = _compute_priority_breakdown(
            is_impacted=is_impacted,
            criticality=comp.criticality,
            rto_seconds=rto,
            chosen_rp=chosen_rp,
        )

        reasons: list[str] = []
        if dep_names:
            reasons.append(f"Follows prerequisite dependencies {dep_names}")
        else:
            reasons.append("No unmet prerequisite dependencies")
        reasons.append(f"criticality={comp.criticality}")
        if rto is not None:
            reasons.append(f"contract RTO={rto}s")
        if is_compromised:
            reasons.append(
                f"marked '{compromised_component_statuses[cid]}' "
                "— restore into isolated clean-room environment"
            )
        elif cid in downstream_ids:
            reasons.append("downstream dependent of affected component")
        if chosen_rp is not None:
            reasons.append(
                f"recommended backup '{chosen_rp.backup_name}' "
                f"({chosen_rp.taint_status}, drill={chosen_rp.last_drill_decision or 'untested'})"
            )
        else:
            reasons.append("no synchronized recovery point available yet")

        ordered_steps.append(
            {
                "step_order": step_order,
                "phase": "clean_room_restore" if is_compromised else "restore",
                "application_id": str(app_obj.id),
                "application_name": app_obj.name,
                "component_id": str(comp.id),
                "component_name": comp.name,
                "component_type": comp.component_type,
                "criticality": comp.criticality,
                "depends_on": dep_names,
                "rto_target_seconds": rto,
                "rpo_target_seconds": rpo,
                "recommended_recovery_point_id": (
                    chosen_rp.recovery_point_id if chosen_rp else None
                ),
                "recommended_backup_name": chosen_rp.backup_name if chosen_rp else None,
                "recovery_point_taint": chosen_rp.taint_status if chosen_rp else None,
                "last_drill_decision": chosen_rp.last_drill_decision if chosen_rp else None,
                "clean_room_validation_required": bool(
                    is_compromised
                    or (
                        chosen_rp is not None
                        and chosen_rp.taint_status != "PRE_INCIDENT_CANDIDATE"
                    )
                ),
                "priority_score": score,
                "score_breakdown": score_breakdown,
                "reason": "; ".join(reasons) + ".",
            }
        )
        step_order += 1

        for neighbor in restore_graph.successors(cid):
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                ready.append(neighbor)
        ready.sort(key=sort_key)

    taint_map = {
        c.recovery_point_id: {
            "application_id": c.application_id,
            "backup_name": c.backup_name,
            "backup_created_at": c.backup_created_at,
            "taint_status": c.taint_status,
            "last_drill_decision": c.last_drill_decision,
            "reason": c.reason,
        }
        for c in blast_radius.recovery_point_classifications
    }

    return GeneratedRecoveryPlan(
        graph_snapshot_hash=blast_radius.graph_snapshot_hash,
        ordered_steps=ordered_steps,
        quarantine_actions=quarantine_actions,
        credential_rotations=credential_rotations,
        taint_classifications=taint_map,
    )
