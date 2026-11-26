"""Applications API endpoints — stub."""
from typing import Any

from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List registered applications")
async def list_applications() -> dict[str, Any]:
    # TODO: Implement in Phase 5 (backend core)
    return {"applications": [], "status": "not_implemented"}


@router.post("", summary="Register a new application", status_code=201)
async def create_application() -> dict[str, str]:
    # TODO: Implement in Phase 5 (backend core)
    return {"status": "not_implemented"}
