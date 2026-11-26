"""Recovery Points API endpoints — stub."""
from typing import Any

from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List recovery points")
async def list_recovery_points() -> dict[str, Any]:
    return {"recovery_points": [], "status": "not_implemented"}
