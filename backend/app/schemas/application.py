"""Application, Component, and Dependency Pydantic schemas."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Criticality = Literal["critical", "high", "medium", "low"]
ComponentType = Literal["database", "application", "cache", "storage", "proxy", "queue", "other"]


class ComponentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    component_type: ComponentType
    criticality: Criticality
    namespace: str = Field(min_length=1, max_length=128)
    image_reference: str | None = Field(default=None, max_length=255)
    image_digest: str | None = Field(default=None, max_length=128)


class ComponentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    application_id: uuid.UUID
    name: str
    component_type: str
    criticality: str
    namespace: str
    image_reference: str | None
    image_digest: str | None


class ApplicationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    criticality: Criticality
    source_namespace: str = Field(min_length=1, max_length=128)
    description: str | None = None
    components: list[ComponentCreate] = Field(default_factory=list)


class ApplicationUpdate(BaseModel):
    criticality: Criticality | None = None
    source_namespace: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = None


class ApplicationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    criticality: str
    source_namespace: str
    description: str | None
    created_at: datetime
    components: list[ComponentResponse] = Field(default_factory=list)


class DependencyCreate(BaseModel):
    from_component_name: str = Field(min_length=1, max_length=128)
    to_component_name: str = Field(min_length=1, max_length=128)
    dependency_type: str = Field(default="DEPENDS_ON", max_length=64)
    confidence: str = Field(default="CONFIGURATION_DERIVED", max_length=64)
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)


class DependencyEdgeResponse(BaseModel):
    id: uuid.UUID
    from_component_id: uuid.UUID
    to_component_id: uuid.UUID
    from_component_name: str
    to_component_name: str
    dependency_type: str
    confidence: str
    evidence_metadata: dict[str, Any]


class DependencyGraphResponse(BaseModel):
    application_id: uuid.UUID
    application_name: str
    nodes: list[ComponentResponse]
    edges: list[DependencyEdgeResponse]
    recommended_recovery_order: list[str]
