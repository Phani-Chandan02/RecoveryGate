"""Dual-layer functional + trust/access blast-radius graph and compromise taint analysis."""
from __future__ import annotations

import json
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import networkx as nx

from app.contracts.contract_attestation import compute_content_hash
from app.contracts.schemas import RecoveryContractDocument
from app.models.application import Application, ApplicationComponent, ComponentDependency
from app.models.recovery import RecoveryPoint
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

ConfidenceLabel = Literal[
    "CONFIGURATION_DERIVED",
    "AUTHORIZATION_VERIFIED",
    "CONNECTIVITY_VERIFIED",
    "INFERRED",
    "UNKNOWN",
]
EdgeLayer = Literal["functional", "trust_access"]

BLAST_RADIUS_DISCLAIMER = (
    "Blast-radius exposure paths derived from configuration and RBAC relationships "
    "represent potential exposure only and do not constitute confirmed attacker movement."
)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive SQLite timestamps to UTC for safe datetime comparisons."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@dataclass(frozen=True)
class GraphNode:
    """Node in RecoveryGate's dual-layer functional + trust/access graph."""

    node_id: str
    label: str
    node_kind: str
    application_id: str | None = None
    application_name: str | None = None
    criticality: str | None = None
    component_type: str | None = None
    namespace: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphEdge:
    """Directed edge annotated with layer, relation, confidence, and evidence source."""

    source: str
    target: str
    relation: str
    layer: EdgeLayer
    confidence: str
    evidence_ref: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExposurePath:
    """Bounded potential exposure path starting at a compromised/affected component."""

    source_node: str
    target_node: str
    target_label: str
    target_kind: str
    hops: list[dict[str, str]]
    overall_confidence: str
    path_nature: str
    reason: str


@dataclass(frozen=True)
class TaintAssessment:
    """Compromise-window classification for a single recovery point."""

    recovery_point_id: str
    application_id: str
    backup_name: str
    backup_created_at: str
    taint_status: str
    last_drill_decision: str | None
    reason: str


@dataclass(frozen=True)
class BlastRadiusAnalysis:
    """Complete deterministic blast-radius and recovery-point taint analysis."""

    graph_snapshot_hash: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    compromised_node_ids: list[str]
    downstream_impacted_components: list[dict[str, Any]]
    exposure_paths: list[ExposurePath]
    secrets_to_rotate: list[dict[str, Any]]
    shared_volumes: list[dict[str, Any]]
    service_account_findings: list[dict[str, Any]]
    recovery_point_classifications: list[TaintAssessment]
    disclaimer: str = BLAST_RADIUS_DISCLAIMER


def comp_node_id(component_id: uuid.UUID | str) -> str:
    """Canonical node ID for an ApplicationComponent."""
    return f"comp:{component_id}"


def _match_pod_to_component(
    pod: dict[str, Any],
    comps_in_ns: list[ApplicationComponent],
) -> ApplicationComponent | None:
    meta = pod.get("metadata") or {}
    pod_name = str(meta.get("name", ""))
    labels = meta.get("labels") or {}
    label_candidates = {
        str(labels.get("app.kubernetes.io/name", "")),
        str(labels.get("app", "")),
        str(labels.get("app.kubernetes.io/component", "")),
    }
    for comp in comps_in_ns:
        if comp.name in label_candidates or pod_name == comp.name:
            return comp
    for comp in comps_in_ns:
        if pod_name.startswith(f"{comp.name}-"):
            return comp
    return None


def _collect_k8s_trust_edges(
    source_client: K8sClusterClient,
    apps_by_ns: dict[str, list[ApplicationComponent]],
    nodes: dict[str, GraphNode],
    edges: list[GraphEdge],
) -> None:
    """Discover configuration-derived trust/access edges from Kubernetes without Secret values."""
    cluster_role_bindings: list[dict[str, Any]] = []
    try:
        cluster_role_bindings = (
            source_client.get_json("clusterrolebindings")
        ).get("items") or []
    except K8sQueryError:
        cluster_role_bindings = []

    for namespace, comps in apps_by_ns.items():
        if not comps:
            continue
        try:
            pods = (source_client.get_json("pods", namespace=namespace)).get("items") or []
            services = (source_client.get_json("services", namespace=namespace)).get("items") or []
            role_bindings = (
                source_client.get_json("rolebindings", namespace=namespace)
            ).get("items") or []
        except K8sQueryError:
            continue

        pvc_consumers: dict[str, list[str]] = {}
        svc_nodes: list[str] = []
        for svc in services:
            svc_name = str((svc.get("metadata") or {}).get("name", ""))
            if not svc_name:
                continue
            sid = f"svc:{namespace}/{svc_name}"
            if sid not in nodes:
                nodes[sid] = GraphNode(
                    node_id=sid,
                    label=svc_name,
                    node_kind="service",
                    namespace=namespace,
                )
            svc_nodes.append(sid)

        for pod in pods:
            comp = _match_pod_to_component(pod, comps)
            if comp is None:
                continue
            cnode = comp_node_id(comp.id)
            spec = pod.get("spec") or {}
            pod_name = str((pod.get("metadata") or {}).get("name", ""))
            sa_name = str(spec.get("serviceAccountName") or "default")

            sa_id = f"sa:{namespace}/{sa_name}"
            if sa_id not in nodes:
                nodes[sa_id] = GraphNode(
                    node_id=sa_id,
                    label=sa_name,
                    node_kind="service_account",
                    namespace=namespace,
                )
            edges.append(
                GraphEdge(
                    source=cnode,
                    target=sa_id,
                    relation="USES_SERVICE_ACCOUNT",
                    layer="trust_access",
                    confidence="CONFIGURATION_DERIVED",
                    evidence_ref=f"k8s://{namespace}/pod/{pod_name}",
                )
            )

            # Secret references (ONLY names/metadata, NEVER Secret data!)
            secret_names: set[str] = set()
            for vol in spec.get("volumes") or []:
                sec_info = vol.get("secret") or {}
                if sec_info.get("secretName"):
                    secret_names.add(str(sec_info["secretName"]))
                pvc_info = vol.get("persistentVolumeClaim") or {}
                if pvc_info.get("claimName"):
                    pvc_name = str(pvc_info["claimName"])
                    pvc_id = f"pvc:{namespace}/{pvc_name}"
                    if pvc_id not in nodes:
                        nodes[pvc_id] = GraphNode(
                            node_id=pvc_id,
                            label=pvc_name,
                            node_kind="volume",
                            namespace=namespace,
                        )
                    edges.append(
                        GraphEdge(
                            source=cnode,
                            target=pvc_id,
                            relation="MOUNTS_VOLUME",
                            layer="trust_access",
                            confidence="CONFIGURATION_DERIVED",
                            evidence_ref=f"k8s://{namespace}/pod/{pod_name}",
                        )
                    )
                    consumers = pvc_consumers.setdefault(pvc_id, [])
                    if cnode not in consumers:
                        consumers.append(cnode)

            for cont in list(spec.get("containers") or []) + list(
                spec.get("initContainers") or []
            ):
                for ef in cont.get("envFrom") or []:
                    if (ef.get("secretRef") or {}).get("name"):
                        secret_names.add(str(ef["secretRef"]["name"]))
                for ev in cont.get("env") or []:
                    sec_ref = (ev.get("valueFrom") or {}).get("secretKeyRef") or {}
                    if sec_ref.get("name"):
                        secret_names.add(str(sec_ref["name"]))

            for sec_name in sorted(secret_names):
                sec_id = f"secret:{namespace}/{sec_name}"
                if sec_id not in nodes:
                    nodes[sec_id] = GraphNode(
                        node_id=sec_id,
                        label=sec_name,
                        node_kind="secret",
                        namespace=namespace,
                    )
                edges.append(
                    GraphEdge(
                        source=cnode,
                        target=sec_id,
                        relation="MOUNTS_SECRET",
                        layer="trust_access",
                        confidence="CONFIGURATION_DERIVED",
                        evidence_ref=f"k8s://{namespace}/pod/{pod_name}",
                    )
                )

            # Same-namespace Service reachability hint (configuration-derived, not verified)
            for sid in svc_nodes:
                edges.append(
                    GraphEdge(
                        source=cnode,
                        target=sid,
                        relation="CAN_REACH",
                        layer="trust_access",
                        confidence="CONFIGURATION_DERIVED",
                        evidence_ref=f"k8s://{namespace}/services",
                        metadata={
                            "note": "Same-namespace DNS reachability; requires active probe."
                        },
                    )
                )

        # Shared PVC edges between sibling components
        for pvc_id, consumers in pvc_consumers.items():
            if len(consumers) > 1:
                for idx, src_comp in enumerate(consumers):
                    for dst_comp in consumers[idx + 1 :]:
                        edges.append(
                            GraphEdge(
                                source=src_comp,
                                target=dst_comp,
                                relation="SHARES_VOLUME_WITH",
                                layer="trust_access",
                                confidence="CONFIGURATION_DERIVED",
                                evidence_ref=f"k8s://{namespace}/{pvc_id}",
                            )
                        )
                        edges.append(
                            GraphEdge(
                                source=dst_comp,
                                target=src_comp,
                                relation="SHARES_VOLUME_WITH",
                                layer="trust_access",
                                confidence="CONFIGURATION_DERIVED",
                                evidence_ref=f"k8s://{namespace}/{pvc_id}",
                            )
                        )

        # ServiceAccount RBAC authorizations
        for rb in role_bindings:
            rb_name = str((rb.get("metadata") or {}).get("name", ""))
            role_ref = rb.get("roleRef") or {}
            role_label = f"{role_ref.get('kind', 'Role')}/{role_ref.get('name', '')}"
            for subj in rb.get("subjects") or []:
                if subj.get("kind") == "ServiceAccount":
                    sa_id = f"sa:{subj.get('namespace') or namespace}/{subj.get('name', '')}"
                    if sa_id in nodes:
                        rnode = f"rbac:{namespace}/{role_label}"
                        if rnode not in nodes:
                            nodes[rnode] = GraphNode(
                                node_id=rnode,
                                label=role_label,
                                node_kind="rbac_role",
                                namespace=namespace,
                            )
                        edges.append(
                            GraphEdge(
                                source=sa_id,
                                target=rnode,
                                relation="AUTHORIZED_FOR",
                                layer="trust_access",
                                confidence="AUTHORIZATION_VERIFIED",
                                evidence_ref=f"k8s://{namespace}/rolebinding/{rb_name}",
                            )
                        )

        for crb in cluster_role_bindings:
            crb_name = str((crb.get("metadata") or {}).get("name", ""))
            role_ref = crb.get("roleRef") or {}
            role_label = f"ClusterRole/{role_ref.get('name', '')}"
            for subj in crb.get("subjects") or []:
                if subj.get("kind") == "ServiceAccount" and subj.get("namespace") == namespace:
                    sa_id = f"sa:{namespace}/{subj.get('name', '')}"
                    if sa_id in nodes:
                        rnode = f"rbac:cluster/{role_label}"
                        if rnode not in nodes:
                            nodes[rnode] = GraphNode(
                                node_id=rnode,
                                label=role_label,
                                node_kind="rbac_role",
                                namespace="cluster",
                            )
                        edges.append(
                            GraphEdge(
                                source=sa_id,
                                target=rnode,
                                relation="AUTHORIZED_FOR",
                                layer="trust_access",
                                confidence="AUTHORIZATION_VERIFIED",
                                evidence_ref=f"k8s://clusterrolebinding/{crb_name}",
                            )
                        )


def _compute_snapshot_hash(nodes: dict[str, GraphNode], edges: list[GraphEdge]) -> str:
    payload = {
        "nodes": sorted(
            [
                {
                    "id": n.node_id,
                    "kind": n.node_kind,
                    "label": n.label,
                    "app": n.application_id,
                }
                for n in nodes.values()
            ],
            key=lambda x: str(x["id"]),
        ),
        "edges": sorted(
            [
                {
                    "source": e.source,
                    "target": e.target,
                    "relation": e.relation,
                    "layer": e.layer,
                    "confidence": e.confidence,
                }
                for e in edges
            ],
            key=lambda x: (x["source"], x["target"], x["relation"]),
        ),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return compute_content_hash(raw)


def classify_recovery_points(
    recovery_points: list[RecoveryPoint],
    *,
    earliest_compromise_at: datetime | None,
    compromise_window_end: datetime | None = None,
    timing_confidence: str = "UNKNOWN",
    impacted_application_ids: set[uuid.UUID] | None = None,
) -> list[TaintAssessment]:
    """Classify backups against compromise window without assuming post-incident infection."""
    _ = compromise_window_end
    earliest = ensure_utc(earliest_compromise_at)
    assessments: list[TaintAssessment] = []

    for rp in sorted(recovery_points, key=lambda r: r.backup_created_at, reverse=True):
        created = ensure_utc(rp.backup_created_at) or datetime.now(UTC)
        is_impacted_app = (
            impacted_application_ids is None or rp.application_id in impacted_application_ids
        )

        if rp.taint_status == "APPROVED_FOR_RECOVERY":
            status = "APPROVED_FOR_RECOVERY"
            reason = "Explicitly approved for recovery by an authorised engineer."
        elif not is_impacted_app:
            status = "PRE_INCIDENT_CANDIDATE" if earliest else "UNKNOWN"
            reason = "Application has no component marked affected in this incident."
        elif earliest is None or timing_confidence.upper() == "UNKNOWN":
            status = (
                "INVESTIGATION_REQUIRED"
                if rp.application_id in (impacted_application_ids or set())
                else "UNKNOWN"
            )
            reason = (
                "Compromise start time is unknown or unconfirmed; "
                "manual review or clean-room validation required before trusting backup."
            )
        elif created < earliest:
            status = "PRE_INCIDENT_CANDIDATE"
            reason = (
                f"Backup created at {created.isoformat()} predates earliest compromise "
                f"estimate {earliest.isoformat()} (subject to clean-room validation)."
            )
        else:
            status = "TAINTED_CANDIDATE"
            reason = (
                f"Backup created at {created.isoformat()} is on or after earliest compromise "
                f"estimate {earliest.isoformat()}; flagged as TAINTED_CANDIDATE for review "
                "(not automatically classified as infected)."
            )

        assessments.append(
            TaintAssessment(
                recovery_point_id=str(rp.id),
                application_id=str(rp.application_id),
                backup_name=rp.backup_name,
                backup_created_at=created.isoformat(),
                taint_status=status,
                last_drill_decision=rp.last_drill_decision,
                reason=reason,
            )
        )
    return assessments


def analyze_blast_radius(
    *,
    applications: list[Application],
    dependencies: list[ComponentDependency],
    recovery_points: list[RecoveryPoint],
    compromised_component_statuses: dict[uuid.UUID, str],
    earliest_compromise_at: datetime | None = None,
    compromise_window_end: datetime | None = None,
    timing_confidence: str = "UNKNOWN",
    source_k8s_client: K8sClusterClient | None = None,
) -> BlastRadiusAnalysis:
    """Build dual-layer graph and derive explainable potential exposure & taint classifications."""
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    comp_map: dict[uuid.UUID, ApplicationComponent] = {}
    apps_by_ns: dict[str, list[ApplicationComponent]] = {}

    for app_obj in applications:
        for comp in app_obj.components:
            comp_map[comp.id] = comp
            apps_by_ns.setdefault(comp.namespace or app_obj.source_namespace, []).append(comp)
            nid = comp_node_id(comp.id)
            nodes[nid] = GraphNode(
                node_id=nid,
                label=comp.name,
                node_kind="component",
                application_id=str(app_obj.id),
                application_name=app_obj.name,
                criticality=comp.criticality,
                component_type=comp.component_type,
                namespace=comp.namespace,
            )

    for dep in dependencies:
        if dep.from_component_id not in comp_map or dep.to_component_id not in comp_map:
            continue
        is_func = dep.dependency_type == "DEPENDS_ON"
        edges.append(
            GraphEdge(
                source=comp_node_id(dep.from_component_id),
                target=comp_node_id(dep.to_component_id),
                relation=dep.dependency_type,
                layer="functional" if is_func else "trust_access",
                confidence=dep.confidence,
                evidence_ref=f"db://dependency/{dep.id}",
                metadata=dict(dep.evidence_metadata or {}),
            )
        )

    if source_k8s_client is not None:
        _collect_k8s_trust_edges(source_k8s_client, apps_by_ns, nodes, edges)

    # Deduplicate edges cleanly while preserving deterministic ordering
    dedup: dict[tuple[str, str, str, str], GraphEdge] = {}
    for edge in edges:
        key = (edge.source, edge.target, edge.relation, edge.layer)
        if key not in dedup:
            dedup[key] = edge
    final_edges = list(dedup.values())

    multi_graph: nx.MultiDiGraph = nx.MultiDiGraph()
    func_graph: nx.DiGraph = nx.DiGraph()
    for nid, n in nodes.items():
        multi_graph.add_node(nid, node=n)
        if n.node_kind == "component":
            func_graph.add_node(nid)

    for e in final_edges:
        multi_graph.add_edge(e.source, e.target, key=e.relation, edge=e)
        if e.layer == "functional":
            func_graph.add_edge(e.source, e.target)

    compromised_ids = [
        comp_node_id(cid) for cid in compromised_component_statuses if cid in comp_map
    ]

    # Functional downstream dependents: if A DEPENDS_ON B and B is affected, A is impacted.
    downstream_seen: set[str] = set()
    downstream_impacted: list[dict[str, Any]] = []
    for root_nid in compromised_ids:
        if root_nid not in func_graph:
            continue
        for ancestor_nid in sorted(nx.ancestors(func_graph, root_nid)):
            if ancestor_nid in downstream_seen or ancestor_nid in compromised_ids:
                continue
            downstream_seen.add(ancestor_nid)
            node = nodes[ancestor_nid]
            downstream_impacted.append(
                {
                    "node_id": ancestor_nid,
                    "component_name": node.label,
                    "application_id": node.application_id,
                    "application_name": node.application_name,
                    "criticality": node.criticality,
                    "impact_reason": (
                        f"Depends functionally on affected component {nodes[root_nid].label}"
                    ),
                    "confidence": "CONFIGURATION_DERIVED",
                }
            )

    # Bounded BFS along trust_access + dependency edges up to 3 hops for potential exposures
    exposure_paths: list[ExposurePath] = []
    secrets_map: dict[str, dict[str, Any]] = {}
    volumes_map: dict[str, dict[str, Any]] = {}
    sa_findings: list[dict[str, Any]] = []

    for root_nid in compromised_ids:
        queue: deque[tuple[str, list[dict[str, str]]]] = deque([(root_nid, [])])
        visited: set[str] = {root_nid}
        while queue:
            curr, path_hops = queue.popleft()
            if len(path_hops) >= 3:
                continue
            for _, nxt, edge_data in multi_graph.out_edges(curr, data=True):
                graph_edge: GraphEdge = edge_data["edge"]
                hop = {
                    "from": curr,
                    "to": nxt,
                    "relation": graph_edge.relation,
                    "layer": graph_edge.layer,
                    "confidence": graph_edge.confidence,
                    "evidence_ref": graph_edge.evidence_ref,
                }
                next_hops = [*path_hops, hop]
                target_node = nodes[nxt]

                if nxt != root_nid:
                    exposure_paths.append(
                        ExposurePath(
                            source_node=root_nid,
                            target_node=nxt,
                            target_label=target_node.label,
                            target_kind=target_node.node_kind,
                            hops=next_hops,
                            overall_confidence=graph_edge.confidence,
                            path_nature="CONFIGURATION_DERIVED_EXPOSURE",
                            reason=(
                                f"Potential reachability from {nodes[root_nid].label} via "
                                f"{' -> '.join(h['relation'] for h in next_hops)} "
                                "(configuration-derived, not confirmed attacker movement)."
                            ),
                        )
                    )
                if target_node.node_kind == "secret":
                    secrets_map[nxt] = {
                        "secret_name": target_node.label,
                        "namespace": target_node.namespace,
                        "exposed_via_component": nodes[root_nid].label,
                        "confidence": graph_edge.confidence,
                        "action_required": "ROTATE_SECRET",
                    }
                elif target_node.node_kind == "volume":
                    volumes_map[nxt] = {
                        "pvc_name": target_node.label,
                        "namespace": target_node.namespace,
                        "mounted_by": nodes[root_nid].label,
                        "action_required": "FORENSIC_REVIEW_BEFORE_REMOUNT",
                    }
                elif target_node.node_kind == "rbac_role":
                    sa_findings.append(
                        {
                            "role": target_node.label,
                            "namespace": target_node.namespace,
                            "reachable_from_component": nodes[root_nid].label,
                            "confidence": graph_edge.confidence,
                            "evidence_ref": graph_edge.evidence_ref,
                        }
                    )

                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, next_hops))

    impacted_apps = {
        comp_map[cid].application_id
        for cid in compromised_component_statuses
        if cid in comp_map
    }
    for d in downstream_impacted:
        if d.get("application_id"):
            impacted_apps.add(uuid.UUID(str(d["application_id"])))

    rp_taints = classify_recovery_points(
        recovery_points,
        earliest_compromise_at=earliest_compromise_at,
        compromise_window_end=compromise_window_end,
        timing_confidence=timing_confidence,
        impacted_application_ids=impacted_apps,
    )

    snapshot_hash = _compute_snapshot_hash(nodes, final_edges)
    return BlastRadiusAnalysis(
        graph_snapshot_hash=snapshot_hash,
        nodes=list(nodes.values()),
        edges=final_edges,
        compromised_node_ids=compromised_ids,
        downstream_impacted_components=downstream_impacted,
        exposure_paths=exposure_paths,
        secrets_to_rotate=list(secrets_map.values()),
        shared_volumes=list(volumes_map.values()),
        service_account_findings=sa_findings,
        recovery_point_classifications=rp_taints,
    )


def validate_blast_radius_snapshot(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    contract: RecoveryContractDocument,
) -> ValidatorFinding:
    """Capture dual-layer trust/access graph snapshot hash for recovery assurance reports."""
    evidence_ref = f"blast-radius://{target_namespace}"
    if not contract.blast_radius.enabled:
        return ValidatorFinding(
            category="blast_radius",
            validator_name="blast_radius_graph_audit",
            outcome="SKIPPED_DISABLED",
            mandatory=False,
            evidence_ref=evidence_ref,
            explanation="blast_radius is disabled in Recovery Contract.",
        )

    app_id = uuid.uuid4()
    app_row = Application(
        id=app_id,
        name=contract.application.name,
        criticality=contract.application.criticality,
        source_namespace=target_namespace,
        description=contract.application.description,
    )
    comp_map: dict[str, ApplicationComponent] = {}
    for comp_spec in contract.components:
        comp_id = uuid.uuid4()
        comp_row = ApplicationComponent(
            id=comp_id,
            application_id=app_id,
            name=comp_spec.name,
            component_type=comp_spec.type,
            criticality=comp_spec.criticality,
            namespace=target_namespace,
            image_reference=comp_spec.image_reference,
        )
        comp_map[comp_spec.name] = comp_row

    deps: list[ComponentDependency] = []
    for comp_spec in contract.components:
        src = comp_map[comp_spec.name]
        for dep_name in comp_spec.depends_on:
            dst = comp_map.get(dep_name)
            if dst is not None:
                deps.append(
                    ComponentDependency(
                        id=uuid.uuid4(),
                        from_component_id=src.id,
                        to_component_id=dst.id,
                        dependency_type="DEPENDS_ON",
                        confidence="CONFIGURATION_DERIVED",
                        evidence_metadata={},
                    )
                )

    app_row.components = list(comp_map.values())
    analysis = analyze_blast_radius(
        applications=[app_row],
        dependencies=deps,
        compromised_component_statuses={},
        recovery_points=[],
        earliest_compromise_at=None,
        source_k8s_client=recovery_client,
    )
    trust_edges = [e for e in analysis.edges if e.layer == "trust_access"]
    return ValidatorFinding(
        category="blast_radius",
        validator_name="blast_radius_graph_audit",
        outcome="PASS",
        mandatory=True,
        evidence_ref=evidence_ref,
        explanation=(
            f"Recorded dual-layer dependency snapshot {analysis.graph_snapshot_hash} "
            f"({len(analysis.nodes)} node(s), {len(analysis.edges)} edge(s))."
        ),
        findings={
            "graph_snapshot_hash": analysis.graph_snapshot_hash,
            "node_count": len(analysis.nodes),
            "edge_count": len(analysis.edges),
            "trust_access_edge_count": len(trust_edges),
            "disclaimer": BLAST_RADIUS_DISCLAIMER,
        },
    )
