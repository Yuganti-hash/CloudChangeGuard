"""Pydantic schemas for Phase 2 PostgreSQL scan history and change event endpoints."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ScanRunSummary(BaseModel):
    """Summary representation of a persisted scan execution."""

    id: str
    project_id: str
    scan_type: str
    scan_mode: str
    status: str
    resource_count: int
    started_at: datetime
    completed_at: Optional[datetime] = None
    error_message: Optional[str] = None
    change_event_count: int = 0
    snapshot_count: int = 0


class ScanHistoryResponse(BaseModel):
    """Paginated response model for GET /api/v1/scans/history."""

    total: int
    limit: int
    offset: int
    items: List[ScanRunSummary] = Field(default_factory=list)


class ChangeEventSummary(BaseModel):
    """Summary record of a detected cloud configuration change event."""

    id: str
    project_id: str
    resource_id: str
    resource_name: str
    display_name: Optional[str] = None
    asset_type: str
    scan_run_id: str
    action: str
    classification: str
    risk_delta: int
    actor_email: Optional[str] = None
    event_source: Optional[str] = None
    event_timestamp: datetime
    diff_summary: Dict[str, Any] = Field(default_factory=dict)


class ChangeEventDetail(ChangeEventSummary):
    """Full change event record including sanitized before/after JSONB state."""

    before_state: Optional[Dict[str, Any]] = None
    after_state: Optional[Dict[str, Any]] = None


class ChangeHistoryResponse(BaseModel):
    """Paginated response model for GET /api/v1/changes/history."""

    total: int
    limit: int
    offset: int
    items: List[ChangeEventSummary] = Field(default_factory=list)


class ScanDetailResponse(BaseModel):
    """Detailed persisted view of a scan run with its change events and findings summary."""

    scan: ScanRunSummary
    open_finding_count: int = 0
    resolved_finding_count: int = 0
    attack_path_count: int = 0
    change_events: List[ChangeEventSummary] = Field(default_factory=list)
