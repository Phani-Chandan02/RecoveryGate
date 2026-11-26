"""Health check endpoints."""
from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="API health check")
async def api_health() -> dict:
    return {"status": "ok"}
