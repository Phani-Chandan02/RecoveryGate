"""Business service for Add-On 3 CNI capabilities and active network containment probing."""
from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.contracts.contract_engine import load_and_validate_contract
from app.contracts.schemas import RecoveryContractDocument
from app.core.config import settings
from app.models.contract import ContractVersion, RecoveryContract
from app.recovery.provider import RecoverySafetyError, validate_disposable_recovery_target
from app.schemas.network_containment import (
    ClusterNetworkCapabilitiesResponse,
    NetworkContainmentProbeRequest,
    NetworkContainmentProbeResponse,
    ProbeResultOut,
)
from app.security.containment_prober import (
    ContainmentProbeRunner,
    inspect_cluster_cni,
    validate_network_containment,
)
from app.services.application_service import get_application_or_404
from app.services.audit_service import record_audit_log
from app.validation.base import K8sClusterClient


def _build_ad_hoc_probe_contract(
    app_name: str, payload: NetworkContainmentProbeRequest
) -> RecoveryContractDocument:
    allowed_yaml = "\n".join(f'      - "{c}"' for c in payload.allowed_cni)
    raw = f"""
contract_version: "2.0"
application:
  name: "{app_name}"
  criticality: "high"
recovery_objectives:
  rto_seconds: 900
  rpo_seconds: 300
components:
  - name: "{app_name}"
    type: "application"
    criticality: "high"
network_containment:
  enabled: true
  enforcement:
    required: true
    allowed_cni:
{allowed_yaml}
  isolation:
    block_source_namespace_access: {"true" if payload.block_source_namespace_access else "false"}
    enforce_egress_restrictions: {"true" if payload.enforce_egress_restrictions else "false"}
    restrict_dns: {"true" if payload.restrict_dns else "false"}
    restrict_kubernetes_api_access: {"true" if payload.restrict_kubernetes_api_access else "false"}
  positive_controls_required: {"true" if payload.positive_controls_required else "false"}
"""
    parsed = load_and_validate_contract(raw)
    assert parsed.valid and parsed.document is not None
    return parsed.document


async def get_recovery_cluster_capabilities(
    *,
    recovery_client: K8sClusterClient | None = None,
    allowed_cni: list[str] | None = None,
) -> ClusterNetworkCapabilitiesResponse:
    """Detect live CNI implementation and NetworkPolicy enforcement capability."""
    client = recovery_client or K8sClusterClient(
        settings.RECOVERY_KUBECONFIG,
        kubectl_binary=settings.KUBECTL_BINARY,
    )
    report = inspect_cluster_cni(client, allowed_cni=allowed_cni)
    return ClusterNetworkCapabilitiesResponse(
        cluster_id=settings.RECOVERY_CLUSTER_ID,
        cni_name=report.cni_name,
        cni_version=report.cni_version,
        enforcement_supported=report.enforcement_supported,
        allowed_by_contract=report.allowed_by_contract,
        cni_pods=report.cni_pods,
        daemonset_names=report.daemonset_names,
        node_count=report.node_count,
        explanation=report.explanation,
    )


async def execute_containment_probe(
    db: AsyncSession,
    app_id: uuid.UUID,
    payload: NetworkContainmentProbeRequest,
    *,
    actor_id: uuid.UUID | None,
    recovery_client: K8sClusterClient | None = None,
    probe_runner: ContainmentProbeRunner | None = None,
) -> NetworkContainmentProbeResponse:
    """Run controlled positive + negative containment probes on an isolated recovery namespace."""
    app = await get_application_or_404(db, app_id)
    try:
        validate_disposable_recovery_target(
            payload.target_namespace, source_namespace=app.source_namespace
        )
    except RecoverySafetyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    doc: RecoveryContractDocument
    if payload.contract_version_id is not None:
        cv = (
            await db.execute(
                select(ContractVersion)
                .join(RecoveryContract, RecoveryContract.id == ContractVersion.contract_id)
                .where(
                    ContractVersion.id == payload.contract_version_id,
                    RecoveryContract.application_id == app_id,
                )
            )
        ).scalar_one_or_none()
        if cv is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"ContractVersion {payload.contract_version_id} not found for app {app_id}",
            )
        parsed = load_and_validate_contract(cv.raw_yaml)
        if not parsed.valid or parsed.document is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Stored contract version failed YAML validation.",
            )
        doc = parsed.document
    else:
        doc = _build_ad_hoc_probe_contract(app.name, payload)

    client = recovery_client or K8sClusterClient(
        settings.RECOVERY_KUBECONFIG,
        kubectl_binary=settings.KUBECTL_BINARY,
    )
    finding, duration = validate_network_containment(
        client,
        target_namespace=payload.target_namespace,
        source_namespace=app.source_namespace,
        contract=doc,
        probe_runner=probe_runner,
    )

    cni_dict: dict[str, Any] = dict((finding.findings or {}).get("cni") or {})
    raw_probes: list[dict[str, Any]] = list((finding.findings or {}).get("probes") or [])

    await record_audit_log(
        db,
        user_id=actor_id,
        action="network_containment.probe",
        resource_type="application",
        resource_id=str(app_id),
        context={
            "target_namespace": payload.target_namespace,
            "outcome": finding.outcome,
            "failure_code": finding.failure_code,
            "cni": cni_dict.get("cni_name"),
            "duration_seconds": duration,
        },
    )
    await db.commit()

    return NetworkContainmentProbeResponse(
        application_id=app_id,
        target_namespace=payload.target_namespace,
        outcome=finding.outcome,
        failure_code=finding.failure_code,
        explanation=finding.explanation,
        duration_seconds=duration,
        cni=ClusterNetworkCapabilitiesResponse(
            cluster_id=settings.RECOVERY_CLUSTER_ID,
            cni_name=str(cni_dict.get("cni_name", "unknown")),
            cni_version=cni_dict.get("cni_version"),
            enforcement_supported=bool(cni_dict.get("enforcement_supported", False)),
            allowed_by_contract=bool(cni_dict.get("allowed_by_contract", False)),
            cni_pods=list(cni_dict.get("cni_pods") or []),
            daemonset_names=list(cni_dict.get("daemonset_names") or []),
            node_count=int(cni_dict.get("node_count") or 0),
            explanation=str(cni_dict.get("explanation", "")),
        ),
        probes=[
            ProbeResultOut(
                probe_id=str(p.get("probe_id", "")),
                name=str(p.get("name", "")),
                outcome=str(p.get("outcome", "UNKNOWN")),
                failure_code=p.get("failure_code"),
                positive_control_passed=p.get("positive_control_passed"),
                target=str(p.get("target", "")),
                explanation=str(p.get("explanation", "")),
                details=dict(p.get("details") or {}),
            )
            for p in raw_probes
        ],
    )
