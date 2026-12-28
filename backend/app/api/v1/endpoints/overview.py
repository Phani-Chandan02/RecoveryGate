"""Executive Overview summary REST endpoint."""
from __future__ import annotations

from fastapi import APIRouter

from app.core.security import DbSession, ViewerUser
from app.schemas.overview import OverviewSummaryResponse
from app.services import overview_service

router = APIRouter()


@router.get(
    "",
    response_model=OverviewSummaryResponse,
    summary="Fetch real PostgreSQL-backed readiness overview and recent activity",
)
async def get_overview(
    db: DbSession,
    _user: ViewerUser,
) -> OverviewSummaryResponse:
    return await overview_service.get_overview_summary(db)
