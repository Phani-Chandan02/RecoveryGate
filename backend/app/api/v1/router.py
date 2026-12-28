"""Top-level API v1 router."""
from fastapi import APIRouter

from app.api.v1.endpoints import (
    applications,
    audit_logs,
    auth,
    contracts,
    drills,
    health,
    incidents,
    network_containment,
    overview,
    pvc_baselines,
    recovery_points,
    reports,
    secret_lineage,
)

api_router = APIRouter()

api_router.include_router(health.router, prefix="/health", tags=["Health"])
api_router.include_router(overview.router, prefix="/overview", tags=["Overview"])
api_router.include_router(audit_logs.router, prefix="/audit-logs", tags=["Audit Logs"])
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(applications.router, prefix="/applications", tags=["Applications"])
api_router.include_router(contracts.router, prefix="/contracts", tags=["Recovery Contracts"])
api_router.include_router(
    pvc_baselines.router, prefix="/pvc-baselines", tags=["PVC Forensics Baselines"]
)
api_router.include_router(
    secret_lineage.router, prefix="/secret-fingerprints", tags=["Secret Lineage"]
)
api_router.include_router(
    network_containment.router,
    prefix="/network-containment",
    tags=["Runtime Network Containment"],
)
api_router.include_router(
    recovery_points.router, prefix="/recovery-points", tags=["Recovery Points"]
)
api_router.include_router(drills.router, prefix="/drills", tags=["Recovery Drills"])
api_router.include_router(incidents.router, prefix="/incidents", tags=["Incidents"])
api_router.include_router(reports.router, prefix="/reports", tags=["Evidence Reports"])
