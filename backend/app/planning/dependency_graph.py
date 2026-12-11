"""Directed functional dependency graph and recovery ordering utilities.

Convention:
    If component A depends on component B (A --DEPENDS_ON--> B),
    the operational recovery order MUST place B before A.
"""
from __future__ import annotations

from dataclasses import dataclass

import networkx as nx


class DependencyCycleError(ValueError):
    """Raised when component dependencies contain a directed cycle."""

    def __init__(self, cycle: list[str]) -> None:
        self.cycle = cycle
        super().__init__(f"Dependency cycle detected: {' -> '.join(cycle)}")


@dataclass(frozen=True)
class ComponentNode:
    """Node metadata for dependency ordering."""

    name: str
    criticality: str = "medium"
    component_type: str = "application"
    depends_on: tuple[str, ...] = ()


CRITICALITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


def build_dependency_graph(components: list[ComponentNode]) -> nx.DiGraph:
    """Build a directed dependency graph where edge (A -> B) means A depends on B."""
    graph: nx.DiGraph = nx.DiGraph()
    names = {c.name for c in components}

    for comp in components:
        graph.add_node(
            comp.name,
            criticality=comp.criticality,
            component_type=comp.component_type,
        )

    for comp in components:
        for dep in comp.depends_on:
            if dep not in names:
                raise ValueError(
                    f"Component '{comp.name}' depends on unknown component '{dep}'"
                )
            if dep == comp.name:
                raise DependencyCycleError([comp.name, comp.name])
            graph.add_edge(comp.name, dep, relation="DEPENDS_ON")

    return graph


def detect_cycles(graph: nx.DiGraph) -> list[list[str]]:
    """Return all directed cycles present in the dependency graph."""
    return [list(cycle) for cycle in nx.simple_cycles(graph)]


def compute_recovery_order(components: list[ComponentNode]) -> list[str]:
    """Return deterministic restoration order (dependencies before dependents).

    Uses Kahn's topological ordering over the reversed DEPENDS_ON graph
    (B -> A meaning B must be restored before A), breaking ties by
    higher criticality then component name.
    """
    dep_graph = build_dependency_graph(components)
    cycles = detect_cycles(dep_graph)
    if cycles:
        cycle_path = [*cycles[0], cycles[0][0]]
        raise DependencyCycleError(cycle_path)

    # Reverse edges so B -> A means "B must recover before A".
    restore_graph = dep_graph.reverse(copy=True)
    node_map = {c.name: c for c in components}

    def sort_key(name: str) -> tuple[int, str]:
        node = node_map[name]
        return (CRITICALITY_RANK.get(node.criticality, 99), name)

    ordered: list[str] = []
    in_degree: dict[str, int] = dict(restore_graph.in_degree())
    ready = sorted([n for n, deg in in_degree.items() if deg == 0], key=sort_key)

    while ready:
        current = ready.pop(0)
        ordered.append(current)
        for neighbor in restore_graph.successors(current):
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                ready.append(neighbor)
        ready.sort(key=sort_key)

    return ordered


def get_upstream_and_downstream(
    graph: nx.DiGraph, node_name: str
) -> tuple[list[str], list[str]]:
    """Return (upstream_dependencies, downstream_dependents) for a component.

    In A --DEPENDS_ON--> B:
      - B is an upstream dependency of A (A needs B).
      - A is a downstream dependent of B (if B fails, A is impacted).
    """
    if node_name not in graph:
        raise ValueError(f"Unknown component '{node_name}'")
    upstream = sorted(nx.descendants(graph, node_name))
    downstream = sorted(nx.ancestors(graph, node_name))
    return upstream, downstream
