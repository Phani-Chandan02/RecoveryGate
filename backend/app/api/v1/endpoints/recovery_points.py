"""Recovery Points API endpoints — stub."""
from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List recovery points")
async def list_recovery_points() -> dict:
    return {"recovery_points": [], "status": "not_implemented"}
