"""Recovery Drills API endpoints — stub."""
from typing import Any

from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List recovery drills")
async def list_drills() -> dict[str, Any]:
    return {"drills": [], "status": "not_implemented"}


@router.post("", summary="Trigger a recovery drill", status_code=202)
async def create_drill() -> dict[str, str]:
    return {"status": "not_implemented"}
