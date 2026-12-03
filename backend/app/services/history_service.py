"""Query service for PostgreSQL scan history and change event endpoints."""

from datetime import datetime
from typing import Optional

from sqlalchemy import desc, func, select

from app.core.config import Settings
from app.core.exceptions import GCPInventoryError
from app.db.models import AttackPathRecord, ChangeEvent, CloudResource, ResourceSnapshot, ScanRun, SecurityFindingRecord
from app.db.session import database_session
from app.schemas.persistence import (
    ChangeEventDetail,
    ChangeEventSummary,
    ChangeHistoryResponse,
    ScanDetailResponse,
    ScanHistoryResponse,
    ScanRunSummary,
)


def _resolve_event_source(event: ChangeEvent, scan_type: Optional[str]) -> str:
    summary = event.diff_summary if isinstance(event.diff_summary, dict) else {}
    explicit = summary.get("event_source")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    if scan_type == "realtime_event":
        return "PUBSUB_ASSET_FEED"
    if scan_type == "security_snapshot":
        return "SECURITY_SNAPSHOT_SCAN"
    if scan_type == "inventory":
        return "INVENTORY_SCAN"
    return "SNAPSHOT_SCAN"


def list_change_history(
    settings: Settings,
    limit: int = 50,
    offset: int = 0,
    project_id: Optional[str] = None,
    resource_name: Optional[str] = None,
    action: Optional[str] = None,
    classification: Optional[str] = None,
    scan_type: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> ChangeHistoryResponse:
    """Return paginated and filtered cloud change events from PostgreSQL."""
    with database_session(settings) as session:
        filters = []
        if project_id:
            filters.append(ChangeEvent.project_id == project_id.strip())
        if resource_name:
            term = f"%{resource_name.strip()}%"
            filters.append(CloudResource.resource_name.ilike(term))
        if action:
            filters.append(ChangeEvent.action == action.strip().upper())
        if classification:
            filters.append(ChangeEvent.classification == classification.strip().upper())
        if scan_type:
            filters.append(ScanRun.scan_type == scan_type.strip().lower())
        if start_date:
            filters.append(ChangeEvent.event_timestamp >= start_date)
        if end_date:
            filters.append(ChangeEvent.event_timestamp <= end_date)

        count_stmt = (
            select(func.count(ChangeEvent.id))
            .select_from(ChangeEvent)
            .join(CloudResource, ChangeEvent.resource_id == CloudResource.id)
            .outerjoin(ScanRun, ChangeEvent.scan_run_id == ScanRun.id)
        )
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(session.scalar(count_stmt) or 0)

        rows_stmt = (
            select(ChangeEvent, CloudResource, ScanRun.scan_type)
            .join(CloudResource, ChangeEvent.resource_id == CloudResource.id)
            .outerjoin(ScanRun, ChangeEvent.scan_run_id == ScanRun.id)
        )
        if filters:
            rows_stmt = rows_stmt.where(*filters)
        rows_stmt = (
            rows_stmt.order_by(desc(ChangeEvent.event_timestamp))
            .offset(offset)
            .limit(limit)
        )
        rows = session.execute(rows_stmt).all()

        items = [
            ChangeEventSummary(
                id=event.id,
                project_id=event.project_id,
                resource_id=event.resource_id,
                resource_name=resource.resource_name,
                display_name=resource.display_name,
                asset_type=resource.asset_type,
                scan_run_id=event.scan_run_id,
                action=event.action,
                classification=event.classification,
                risk_delta=event.risk_delta,
                actor_email=event.actor_email,
                event_source=_resolve_event_source(event, scan_type),
                event_timestamp=event.event_timestamp,
                diff_summary=dict(event.diff_summary or {}),
            )
            for event, resource, scan_type in rows
        ]
        return ChangeHistoryResponse(total=total, limit=limit, offset=offset, items=items)


def get_change_event_detail(settings: Settings, event_id: str) -> ChangeEventDetail:
    """Return a single persisted change event with before/after JSONB state."""
    with database_session(settings) as session:
        row = session.execute(
            select(ChangeEvent, CloudResource, ScanRun.scan_type)
            .join(CloudResource, ChangeEvent.resource_id == CloudResource.id)
            .outerjoin(ScanRun, ChangeEvent.scan_run_id == ScanRun.id)
            .where(ChangeEvent.id == event_id)
        ).first()

        if row is None:
            raise GCPInventoryError(
                status_code=404,
                error_code="change_event_not_found",
                detail=f"Change event '{event_id}' was not found.",
            )

        event, resource, scan_type = row
        return ChangeEventDetail(
            id=event.id,
            project_id=event.project_id,
            resource_id=event.resource_id,
            resource_name=resource.resource_name,
            display_name=resource.display_name,
            asset_type=resource.asset_type,
            scan_run_id=event.scan_run_id,
            action=event.action,
            classification=event.classification,
            risk_delta=event.risk_delta,
            actor_email=event.actor_email,
            event_source=_resolve_event_source(event, scan_type),
            event_timestamp=event.event_timestamp,
            diff_summary=dict(event.diff_summary or {}),
            before_state=event.before_state,
            after_state=event.after_state,
        )


def list_scan_history(
    settings: Settings,
    limit: int = 50,
    offset: int = 0,
    project_id: Optional[str] = None,
    scan_type: Optional[str] = None,
    status: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> ScanHistoryResponse:
    """Return paginated scan run history from PostgreSQL."""
    with database_session(settings) as session:
        filters = []
        if project_id:
            filters.append(ScanRun.project_id == project_id.strip())
        if scan_type:
            filters.append(ScanRun.scan_type == scan_type.strip().lower())
        if status:
            filters.append(ScanRun.status == status.strip().lower())
        if start_date:
            filters.append(ScanRun.started_at >= start_date)
        if end_date:
            filters.append(ScanRun.started_at <= end_date)

        count_stmt = select(func.count(ScanRun.id))
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(session.scalar(count_stmt) or 0)

        rows_stmt = select(ScanRun)
        if filters:
            rows_stmt = rows_stmt.where(*filters)
        rows_stmt = rows_stmt.order_by(desc(ScanRun.started_at)).offset(offset).limit(limit)
        scans = list(session.scalars(rows_stmt).all())

        items = []
        for scan in scans:
            change_cnt = int(
                session.scalar(
                    select(func.count(ChangeEvent.id)).where(ChangeEvent.scan_run_id == scan.id)
                )
                or 0
            )
            snap_cnt = int(
                session.scalar(
                    select(func.count(ResourceSnapshot.id)).where(
                        ResourceSnapshot.scan_run_id == scan.id
                    )
                )
                or 0
            )
            items.append(
                ScanRunSummary(
                    id=scan.id,
                    project_id=scan.project_id,
                    scan_type=scan.scan_type,
                    scan_mode=scan.scan_mode,
                    status=scan.status,
                    resource_count=scan.resource_count,
                    started_at=scan.started_at,
                    completed_at=scan.completed_at,
                    error_message=scan.error_message,
                    change_event_count=change_cnt,
                    snapshot_count=snap_cnt,
                )
            )
        return ScanHistoryResponse(total=total, limit=limit, offset=offset, items=items)


def get_scan_detail(settings: Settings, scan_id: str) -> ScanDetailResponse:
    """Return detailed scan run metadata along with associated change events and counts."""
    with database_session(settings) as session:
        scan = session.get(ScanRun, scan_id)
        if scan is None:
            raise GCPInventoryError(
                status_code=404,
                error_code="scan_run_not_found",
                detail=f"Scan run '{scan_id}' was not found.",
            )

        change_cnt = int(
            session.scalar(
                select(func.count(ChangeEvent.id)).where(ChangeEvent.scan_run_id == scan.id)
            )
            or 0
        )
        snap_cnt = int(
            session.scalar(
                select(func.count(ResourceSnapshot.id)).where(
                    ResourceSnapshot.scan_run_id == scan.id
                )
            )
            or 0
        )
        open_findings = int(
            session.scalar(
                select(func.count(SecurityFindingRecord.id)).where(
                    SecurityFindingRecord.last_scan_run_id == scan.id,
                    SecurityFindingRecord.status == "OPEN",
                )
            )
            or 0
        )
        resolved_findings = int(
            session.scalar(
                select(func.count(SecurityFindingRecord.id)).where(
                    SecurityFindingRecord.last_scan_run_id == scan.id,
                    SecurityFindingRecord.status == "RESOLVED",
                )
            )
            or 0
        )
        attack_paths_cnt = int(
            session.scalar(
                select(func.count(AttackPathRecord.id)).where(
                    AttackPathRecord.scan_run_id == scan.id
                )
            )
            or 0
        )

        event_rows = session.execute(
            select(ChangeEvent, CloudResource)
            .join(CloudResource, ChangeEvent.resource_id == CloudResource.id)
            .where(ChangeEvent.scan_run_id == scan.id)
            .order_by(desc(ChangeEvent.event_timestamp))
        ).all()

        events = [
            ChangeEventSummary(
                id=ev.id,
                project_id=ev.project_id,
                resource_id=ev.resource_id,
                resource_name=res.resource_name,
                display_name=res.display_name,
                asset_type=res.asset_type,
                scan_run_id=ev.scan_run_id,
                action=ev.action,
                classification=ev.classification,
                risk_delta=ev.risk_delta,
                actor_email=ev.actor_email,
                event_timestamp=ev.event_timestamp,
                diff_summary=dict(ev.diff_summary or {}),
            )
            for ev, res in event_rows
        ]

        return ScanDetailResponse(
            scan=ScanRunSummary(
                id=scan.id,
                project_id=scan.project_id,
                scan_type=scan.scan_type,
                scan_mode=scan.scan_mode,
                status=scan.status,
                resource_count=scan.resource_count,
                started_at=scan.started_at,
                completed_at=scan.completed_at,
                error_message=scan.error_message,
                change_event_count=change_cnt,
                snapshot_count=snap_cnt,
            ),
            open_finding_count=open_findings,
            resolved_finding_count=resolved_findings,
            attack_path_count=attack_paths_cnt,
            change_events=events,
        )
