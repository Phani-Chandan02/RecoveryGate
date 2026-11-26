"""Applications API endpoints — stub."""
from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List registered applications")
async def list_applications() -> dict:
    # TODO: Implement in Phase 3 (backend core)
    return {"applications": [], "status": "not_implemented"}


@router.post("", summary="Register a new application", status_code=201)
async def create_application() -> dict:
    # TODO: Implement in Phase 3 (backend core)
    return {"status": "not_implemented"}
