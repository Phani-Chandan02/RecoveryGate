"""Recovery Drills API endpoints — stub."""
from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List recovery drills")
async def list_drills() -> dict:
    return {"drills": [], "status": "not_implemented"}


@router.post("", summary="Trigger a recovery drill", status_code=202)
async def create_drill() -> dict:
    return {"status": "not_implemented"}
