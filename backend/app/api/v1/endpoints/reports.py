"""Evidence Reports API endpoints — stub."""
from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List evidence reports")
async def list_reports() -> dict:
    return {"reports": [], "status": "not_implemented"}
