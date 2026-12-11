"""Worker-facing contract verification wrapper (Add-On 2)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from app.contracts.contract_attestation import (
    ContractVerificationResult,
    PublicKeyRegistry,
    verify_contract_attestation,
)


def verify_contract_before_execution(
    *,
    contract_content: dict[str, Any],
    expected_content_hash: str | None,
    signature_b64: str | None,
    signer_key_id: str | None,
    key_registry: PublicKeyRegistry,
    is_revoked: bool = False,
    version_number: int = 1,
    latest_approved_version: int | None = None,
    rollback_authorized: bool = False,
    expires_at: datetime | None = None,
) -> ContractVerificationResult:
    """Verify contract signature if attestation is required or a signature is supplied."""
    attestation_cfg = contract_content.get("contract_attestation") or {}
    sig_required = bool(attestation_cfg.get("signature_required", False))
    approved_key_ids = attestation_cfg.get("approved_key_ids") or None

    if not sig_required and not signature_b64:
        # Unsigned contracts allowed only when attestation is explicitly disabled.
        from app.contracts.contract_attestation import (
            canonicalize_contract,
            compute_content_hash,
        )

        recomputed = compute_content_hash(canonicalize_contract(contract_content))
        return ContractVerificationResult(
            verified=True,
            decision_override=None,
            failure_code=None,
            recomputed_hash=recomputed,
            message="Contract attestation not required for this contract version.",
        )

    return verify_contract_attestation(
        contract_content=contract_content,
        expected_content_hash=expected_content_hash,
        signature_b64=signature_b64,
        signer_key_id=signer_key_id,
        key_registry=key_registry,
        approved_key_ids=approved_key_ids,
        is_revoked=is_revoked,
        version_number=version_number,
        latest_approved_version=latest_approved_version,
        rollback_authorized=rollback_authorized,
        expires_at=expires_at,
    )
