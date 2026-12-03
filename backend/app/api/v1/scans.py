"""Scan execution history API routes for v1."""

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query

from app.core.config import Settings, get_settings
from app.schemas.persistence import ScanDetailResponse, ScanHistoryResponse
from app.services.history_service import get_scan_detail, list_scan_history

router = APIRouter(prefix="/scans", tags=["Scan History"])


@router.get(
    "/history",
    response_model=ScanHistoryResponse,
    summary="List persisted scan execution runs with pagination and filters",
)
def read_scans_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    project_id: Optional[str] = Query(default=None),
    scan_type: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    settings: Settings = Depends(get_settings),
) -> ScanHistoryResponse:
    """Retrieve historical scan runs persisted in PostgreSQL."""
    return list_scan_history(
        settings=settings,
        limit=limit,
        offset=offset,
        project_id=project_id,
        scan_type=scan_type,
        status=status,
        start_date=start_date,
        end_date=end_date,
    )


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Retrieve persisted details and change events for a single scan run",
)
def read_scan_detail(
    scan_id: str,
    settings: Settings = Depends(get_settings),
) -> ScanDetailResponse:
    """Return scan run summary, finding counts, and associated change events."""
    return get_scan_detail(settings=settings, scan_id=scan_id)
