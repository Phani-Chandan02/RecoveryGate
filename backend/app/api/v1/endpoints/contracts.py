"""Recovery Contracts API endpoints — stub."""
from typing import Any

from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List Recovery Contracts")
async def list_contracts() -> dict[str, Any]:
    return {"contracts": [], "status": "not_implemented"}


@router.post("", summary="Create a Recovery Contract", status_code=201)
async def create_contract() -> dict[str, str]:
    return {"status": "not_implemented"}
