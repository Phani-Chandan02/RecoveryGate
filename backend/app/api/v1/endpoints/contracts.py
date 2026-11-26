"""Recovery Contracts API endpoints — stub."""
from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List Recovery Contracts")
async def list_contracts() -> dict:
    return {"contracts": [], "status": "not_implemented"}


@router.post("", summary="Create a Recovery Contract", status_code=201)
async def create_contract() -> dict:
    return {"status": "not_implemented"}
