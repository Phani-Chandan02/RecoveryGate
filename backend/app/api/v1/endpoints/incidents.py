"""Incidents API endpoints — stub."""
from fastapi import APIRouter

router = APIRouter()


@router.get("", summary="List incident cases")
async def list_incidents() -> dict:
    return {"incidents": [], "status": "not_implemented"}


@router.post("", summary="Create an incident case", status_code=201)
async def create_incident() -> dict:
    return {"status": "not_implemented"}
