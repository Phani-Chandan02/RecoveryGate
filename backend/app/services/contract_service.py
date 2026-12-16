"""Recovery Contract service: versioned persistence, validation, signing, and revocation."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.contracts.contract_attestation import (
    PublicKeyRegistry,
    canonicalize_contract,
    verify_contract_attestation,
)
from app.contracts.contract_engine import (
    ContractParseResult,
    load_and_validate_contract,
)
from app.core.config import settings
from app.models.application import Application
from app.models.contract import ContractVersion, RecoveryContract
from app.schemas.contract import (
    ContractApproveRequest,
    ContractCanonicalResponse,
    ContractCreateRequest,
    ContractValidateResponse,
    ContractValidationErrorOut,
    PlannedCheckOut,
)
from app.services.audit_service import record_audit_log


def load_trusted_contract_keys() -> PublicKeyRegistry:
    """Load trusted Ed25519 contract public keys from configured filesystem paths."""
    registry = PublicKeyRegistry()
    key_dir = Path(settings.CONTRACT_PUBLIC_KEYS_DIR)
    if not key_dir.is_dir() and not key_dir.is_absolute():
        repo_candidate = Path(__file__).resolve().parents[3] / key_dir
        if repo_candidate.is_dir():
            key_dir = repo_candidate
    pub_file = key_dir / "contract_signing.pub"
    if pub_file.is_file():
        registry.register_file(settings.CONTRACT_SIGNING_KEY_ID, pub_file)
    return registry


def to_validate_response(parsed: ContractParseResult) -> ContractValidateResponse:
    if not parsed.valid or parsed.document is None or parsed.assessment_plan is None:
        return ContractValidateResponse(
            valid=False,
            errors=[
                ContractValidationErrorOut(
                    field_path=e.field_path,
                    message=e.message,
                    error_type=e.error_type,
                )
                for e in parsed.errors
            ],
        )
    return ContractValidateResponse(
        valid=True,
        schema_version=parsed.document.contract_version,
        content_hash=parsed.content_hash,
        canonicalization_version=parsed.canonicalization_version,
        recovery_order=parsed.recovery_order,
        planned_checks=[
            PlannedCheckOut(
                category=c.category,
                check_name=c.check_name,
                mandatory=c.mandatory,
                enabled=c.enabled,
                status_hint=c.status_hint,
            )
            for c in parsed.assessment_plan.checks
        ],
    )


async def create_or_add_contract_version(
    db: AsyncSession,
    payload: ContractCreateRequest,
    *,
    actor_id: uuid.UUID | None,
) -> RecoveryContract:
    """Validate YAML contract and create a new contract or immutable next version."""
    app_res = await db.execute(
        select(Application).where(Application.id == payload.application_id)
    )
    if app_res.scalar_one_or_none() is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Application {payload.application_id} not found",
        )

    parsed = load_and_validate_contract(payload.raw_yaml)
    if not parsed.valid or parsed.document is None or parsed.parsed_dict is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": "CONTRACT_VALIDATION_FAILED",
                "errors": [
                    {
                        "field_path": e.field_path,
                        "message": e.message,
                        "error_type": e.error_type,
                    }
                    for e in parsed.errors
                ],
            },
        )

    existing_res = await db.execute(
        select(RecoveryContract)
        .options(selectinload(RecoveryContract.versions))
        .where(
            RecoveryContract.application_id == payload.application_id,
            RecoveryContract.name == payload.name,
        )
    )
    contract = existing_res.scalar_one_or_none()

    if contract is None:
        contract = RecoveryContract(
            application_id=payload.application_id,
            name=payload.name,
            status="draft",
            active_version=None,
        )
        db.add(contract)
        await db.flush()
        next_version = 1
    else:
        max_ver = max((v.version_number for v in contract.versions), default=0)
        next_version = max_ver + 1

    version_row = ContractVersion(
        contract_id=contract.id,
        version_number=next_version,
        schema_version=parsed.document.contract_version,
        raw_yaml=payload.raw_yaml,
        content=parsed.parsed_dict,
        canonicalization_version=parsed.canonicalization_version,
        content_hash=parsed.content_hash or "",
        approval_status="draft",
    )
    db.add(version_row)
    await db.flush()

    await record_audit_log(
        db,
        user_id=actor_id,
        action="contract.version.create",
        resource_type="contract_version",
        resource_id=str(version_row.id),
        context={
            "contract_id": str(contract.id),
            "version_number": next_version,
            "content_hash": version_row.content_hash,
        },
    )
    await db.commit()
    return await get_contract_or_404(db, contract.id)


async def list_contracts(db: AsyncSession) -> list[RecoveryContract]:
    result = await db.execute(
        select(RecoveryContract)
        .options(selectinload(RecoveryContract.versions))
        .order_by(RecoveryContract.created_at.desc())
    )
    return list(result.scalars().all())


async def get_contract_or_404(
    db: AsyncSession, contract_id: uuid.UUID
) -> RecoveryContract:
    result = await db.execute(
        select(RecoveryContract)
        .options(selectinload(RecoveryContract.versions))
        .where(RecoveryContract.id == contract_id)
        .execution_options(populate_existing=True)
    )
    contract = result.scalar_one_or_none()
    if contract is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"RecoveryContract {contract_id} not found",
        )
    return contract


async def _get_contract_version_or_404(
    db: AsyncSession, contract_id: uuid.UUID, version_number: int
) -> tuple[RecoveryContract, ContractVersion]:
    contract = await get_contract_or_404(db, contract_id)
    for v in contract.versions:
        if v.version_number == version_number:
            return contract, v
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Contract {contract_id} version {version_number} not found",
    )


async def get_canonical_payload(
    db: AsyncSession, contract_id: uuid.UUID, version_number: int
) -> ContractCanonicalResponse:
    _, version = await _get_contract_version_or_404(db, contract_id, version_number)
    canonical_bytes = canonicalize_contract(version.content)
    return ContractCanonicalResponse(
        contract_id=contract_id,
        version_number=version.version_number,
        canonicalization_version=version.canonicalization_version,
        content_hash=version.content_hash,
        canonical_payload_utf8=canonical_bytes.decode("utf-8"),
    )


async def approve_contract_version(
    db: AsyncSession,
    contract_id: uuid.UUID,
    version_number: int,
    payload: ContractApproveRequest,
    *,
    actor_id: uuid.UUID | None,
    key_registry: PublicKeyRegistry | None = None,
) -> ContractVersion:
    contract, version = await _get_contract_version_or_404(db, contract_id, version_number)
    if version.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot approve a revoked contract version",
        )

    registry = key_registry or load_trusted_contract_keys()
    attestation_cfg = version.content.get("contract_attestation") or {}
    approved_key_ids = attestation_cfg.get("approved_key_ids") or None

    verification = verify_contract_attestation(
        contract_content=version.content,
        expected_content_hash=version.content_hash,
        signature_b64=payload.signature_b64,
        signer_key_id=payload.signer_key_id,
        key_registry=registry,
        approved_key_ids=approved_key_ids,
        is_revoked=version.is_revoked,
        version_number=version.version_number,
        latest_approved_version=contract.active_version,
        expires_at=payload.expires_at,
    )
    if not verification.verified:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "code": verification.failure_code,
                "message": verification.message,
            },
        )

    version.signature = payload.signature_b64
    version.signer_key_id = payload.signer_key_id
    version.approval_status = "approved"
    version.approved_by = actor_id
    version.approved_at = datetime.now(UTC)
    version.expires_at = payload.expires_at

    contract.status = "approved"
    contract.active_version = version.version_number

    await record_audit_log(
        db,
        user_id=actor_id,
        action="contract.version.approve",
        resource_type="contract_version",
        resource_id=str(version.id),
        context={
            "contract_id": str(contract.id),
            "version_number": version.version_number,
            "signer_key_id": payload.signer_key_id,
            "content_hash": version.content_hash,
        },
    )
    await db.commit()
    await db.refresh(version)
    return version


async def revoke_contract_version(
    db: AsyncSession,
    contract_id: uuid.UUID,
    version_number: int,
    *,
    reason: str,
    actor_id: uuid.UUID | None,
) -> ContractVersion:
    contract, version = await _get_contract_version_or_404(db, contract_id, version_number)
    version.is_revoked = True
    version.approval_status = "revoked"
    if contract.active_version == version.version_number:
        contract.active_version = None
        contract.status = "revoked"

    await record_audit_log(
        db,
        user_id=actor_id,
        action="contract.version.revoke",
        resource_type="contract_version",
        resource_id=str(version.id),
        context={
            "contract_id": str(contract.id),
            "version_number": version.version_number,
            "reason": reason,
        },
    )
    await db.commit()
    await db.refresh(version)
    return version
