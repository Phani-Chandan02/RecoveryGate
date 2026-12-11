"""Unit tests for directed functional dependency graph and recovery ordering."""
from __future__ import annotations

import pytest

from app.planning.dependency_graph import (
    ComponentNode,
    DependencyCycleError,
    build_dependency_graph,
    compute_recovery_order,
    get_upstream_and_downstream,
)


def test_gitea_depends_on_postgres_restores_postgres_first() -> None:
    nodes = [
        ComponentNode(name="gitea", criticality="high", depends_on=("postgres",)),
        ComponentNode(name="postgres", criticality="critical", component_type="database"),
    ]
    order = compute_recovery_order(nodes)
    assert order == ["postgres", "gitea"]


def test_multi_tier_dependency_order_places_dependencies_before_dependents() -> None:
    nodes = [
        ComponentNode(name="frontend", criticality="medium", depends_on=("api",)),
        ComponentNode(name="api", criticality="high", depends_on=("postgres", "redis")),
        ComponentNode(name="redis", criticality="high", component_type="cache"),
        ComponentNode(name="postgres", criticality="critical", component_type="database"),
    ]
    order = compute_recovery_order(nodes)
    assert order.index("postgres") < order.index("api")
    assert order.index("redis") < order.index("api")
    assert order.index("api") < order.index("frontend")


def test_cycle_detection_raises_dependency_cycle_error() -> None:
    nodes = [
        ComponentNode(name="service-a", depends_on=("service-b",)),
        ComponentNode(name="service-b", depends_on=("service-a",)),
    ]
    with pytest.raises(DependencyCycleError):
        compute_recovery_order(nodes)


def test_unknown_dependency_raises_value_error() -> None:
    nodes = [ComponentNode(name="gitea", depends_on=("missing-db",))]
    with pytest.raises(ValueError, match="unknown component"):
        compute_recovery_order(nodes)


def test_upstream_and_downstream_identification() -> None:
    nodes = [
        ComponentNode(name="postgres", criticality="critical"),
        ComponentNode(name="api", depends_on=("postgres",)),
        ComponentNode(name="frontend", depends_on=("api",)),
    ]
    graph = build_dependency_graph(nodes)
    upstream, downstream = get_upstream_and_downstream(graph, "api")
    assert upstream == ["postgres"]
    assert downstream == ["frontend"]
