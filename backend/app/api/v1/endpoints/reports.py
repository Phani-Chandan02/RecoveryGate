"""Evidence Reports API endpoints — stub."""
from typing import Any

from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List evidence reports")
async def list_reports() -> dict[str, Any]:
    return {"reports": [], "status": "not_implemented"}
