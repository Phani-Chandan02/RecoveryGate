"""Pydantic v2 REST schemas for Add-On 3 Runtime Network Containment Probing."""
from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, Field


class ClusterNetworkCapabilitiesResponse(BaseModel):
    cluster_id: str
    cni_name: str
    cni_version: str | None
    enforcement_supported: bool
    allowed_by_contract: bool
    cni_pods: list[str]
    daemonset_names: list[str]
    node_count: int
    explanation: str


class NetworkContainmentProbeRequest(BaseModel):
    target_namespace: str = Field(min_length=3, max_length=63)
    contract_version_id: uuid.UUID | None = None
    allowed_cni: list[str] = Field(default_factory=lambda: ["calico", "cilium"])
    positive_controls_required: bool = True
    block_source_namespace_access: bool = True
    enforce_egress_restrictions: bool = True
    restrict_dns: bool = True
    restrict_kubernetes_api_access: bool = True


class ProbeResultOut(BaseModel):
    probe_id: str
    name: str
    outcome: str
    failure_code: str | None
    positive_control_passed: bool | None
    target: str
    explanation: str
    details: dict[str, Any]


class NetworkContainmentProbeResponse(BaseModel):
    application_id: uuid.UUID
    target_namespace: str
    outcome: str
    failure_code: str | None
    explanation: str
    duration_seconds: float
    cni: ClusterNetworkCapabilitiesResponse
    probes: list[ProbeResultOut]
