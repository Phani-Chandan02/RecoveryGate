"""Evidence Reports REST endpoints (JSON, HTML, and independent verification)."""
from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse, Response

from app.core.security import DbSession, ViewerUser
from app.schemas.evidence import EvidenceReportResponse, EvidenceReportVerifyResponse
from app.services import evidence_service

router = APIRouter()


def get_evidence_public_key_dep() -> bytes | None:
    """FastAPI dependency hook allowing tests to supply isolated evidence public keys."""
    return None


EvidencePublicKeyDep = Annotated[bytes | None, Depends(get_evidence_public_key_dep)]


@router.get(
    "",
    response_model=list[EvidenceReportResponse],
    summary="List signed recovery assurance evidence reports",
)
async def list_reports(
    db: DbSession,
    _user: ViewerUser,
    drill_id: uuid.UUID | None = None,
    decision: str | None = None,
) -> list[EvidenceReportResponse]:
    reports = await evidence_service.list_reports(
        db,
        drill_id=drill_id,
        decision=decision,
    )
    return [EvidenceReportResponse.model_validate(r) for r in reports]


@router.get(
    "/{report_id}",
    response_model=None,
    summary="Download an evidence report as JSON or standalone HTML",
)
async def get_report(
    report_id: uuid.UUID,
    db: DbSession,
    _user: ViewerUser,
    report_format: Annotated[Literal["json", "html"], Query(alias="format")] = "json",
) -> Response | EvidenceReportResponse:
    report = await evidence_service.get_report_or_404(db, report_id)
    if report_format == "html":
        return HTMLResponse(
            content=evidence_service.render_stored_report_html(report),
            status_code=200,
        )
    return EvidenceReportResponse.model_validate(report)


@router.post(
    "/{report_id}/verify",
    response_model=EvidenceReportVerifyResponse,
    summary="Independently verify SHA-256 hash and Ed25519 signature of an evidence report",
)
async def verify_report(
    report_id: uuid.UUID,
    db: DbSession,
    current_user: ViewerUser,
    public_key_pem: EvidencePublicKeyDep,
) -> EvidenceReportVerifyResponse:
    return await evidence_service.verify_stored_report(
        db,
        report_id,
        actor_id=current_user.id,
        public_key_pem=public_key_pem,
    )
