"""Recovery Contracts API endpoints."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from app.contracts.contract_engine import load_and_validate_contract
from app.core.security import DbSession, SecurityEngineerUser, ViewerUser
from app.schemas.contract import (
    ContractApproveRequest,
    ContractCanonicalResponse,
    ContractCreateRequest,
    ContractResponse,
    ContractRevokeRequest,
    ContractValidateRequest,
    ContractValidateResponse,
    ContractVersionResponse,
)
from app.services import contract_service

router = APIRouter()


@router.post(
    "/validate",
    response_model=ContractValidateResponse,
    summary="Validate a Recovery Contract YAML specification without saving",
)
async def validate_contract_yaml(
    payload: ContractValidateRequest,
    _user: ViewerUser,
) -> ContractValidateResponse:
    parsed = load_and_validate_contract(payload.raw_yaml)
    return contract_service.to_validate_response(parsed)


@router.post(
    "",
    response_model=ContractResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a Recovery Contract or append a new immutable version",
)
async def create_contract(
    payload: ContractCreateRequest,
    db: DbSession,
    current_user: SecurityEngineerUser,
) -> ContractResponse:
    contract = await contract_service.create_or_add_contract_version(
        db, payload, actor_id=current_user.id
    )
    return ContractResponse.model_validate(contract)


@router.get("", response_model=list[ContractResponse], summary="List Recovery Contracts")
async def list_contracts(
    db: DbSession,
    _user: ViewerUser,
) -> list[ContractResponse]:
    contracts = await contract_service.list_contracts(db)
    return [ContractResponse.model_validate(c) for c in contracts]


@router.get(
    "/{contract_id}",
    response_model=ContractResponse,
    summary="Get Recovery Contract and full version history",
)
async def get_contract(
    contract_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> ContractResponse:
    contract = await contract_service.get_contract_or_404(db, contract_id)
    return ContractResponse.model_validate(contract)


@router.post(
    "/{contract_id}/validate",
    response_model=ContractValidateResponse,
    summary="Re-validate the latest stored version of a Recovery Contract",
)
async def validate_existing_contract(
    contract_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
) -> ContractValidateResponse:
    contract = await contract_service.get_contract_or_404(db, contract_id)
    latest = contract.versions[-1]
    parsed = load_and_validate_contract(latest.raw_yaml)
    return contract_service.to_validate_response(parsed)


@router.post(
    "/{contract_id}/versions/{version_number}/canonical",
    response_model=ContractCanonicalResponse,
    summary="Export canonical JSON bytes and SHA-256 hash for offline Ed25519 signing",
)
async def export_canonical_version(
    contract_id: uuid.UUID,
    version_number: int,
    db: DbSession,
    _user: SecurityEngineerUser,
) -> ContractCanonicalResponse:
    return await contract_service.get_canonical_payload(db, contract_id, version_number)


@router.post(
    "/{contract_id}/versions/{version_number}/approve",
    response_model=ContractVersionResponse,
    summary="Attach detached Ed25519 signature and approve a contract version",
)
async def approve_contract_version(
    contract_id: uuid.UUID,
    version_number: int,
    payload: ContractApproveRequest,
    db: DbSession,
    current_user: SecurityEngineerUser,
) -> ContractVersionResponse:
    version = await contract_service.approve_contract_version(
        db,
        contract_id,
        version_number,
        payload,
        actor_id=current_user.id,
    )
    return ContractVersionResponse.model_validate(version)


@router.post(
    "/{contract_id}/versions/{version_number}/revoke",
    response_model=ContractVersionResponse,
    summary="Revoke an approved or draft contract version",
)
async def revoke_contract_version(
    contract_id: uuid.UUID,
    version_number: int,
    payload: ContractRevokeRequest,
    db: DbSession,
    current_user: SecurityEngineerUser,
) -> ContractVersionResponse:
    version = await contract_service.revoke_contract_version(
        db,
        contract_id,
        version_number,
        reason=payload.reason,
        actor_id=current_user.id,
    )
    return ContractVersionResponse.model_validate(version)
