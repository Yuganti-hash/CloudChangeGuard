"""Phase 3 real-time Pub/Sub consumer status and recent event stream API routes."""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select

from app.core.config import Settings, get_settings
from app.db.models import ProcessedPubSubEvent
from app.db.session import database_session, is_database_configured
from app.schemas.events import (
    ConsumerStatusResponse,
    LiveEventsResponse,
    ProcessedEventItem,
)
from app.services.history_service import list_change_history
from app.services.pubsub_consumer_service import get_pubsub_consumer_manager

router = APIRouter(prefix="/events", tags=["Real-Time Events"])


@router.get(
    "/consumer-status",
    response_model=ConsumerStatusResponse,
    summary="Inspect Pub/Sub consumer health and real-time event processing statistics",
)
def read_consumer_status(
    settings: Settings = Depends(get_settings),
) -> ConsumerStatusResponse:
    """Return live status and processing metrics for the Pub/Sub pull consumer."""
    return get_pubsub_consumer_manager().get_status(settings)


@router.get(
    "/recent",
    response_model=LiveEventsResponse,
    summary="Retrieve Pub/Sub consumer status alongside recent persisted change events and messages",
)
def read_recent_events(
    limit: int = Query(default=20, ge=1, le=100),
    project_id: Optional[str] = Query(default=None),
    include_scans: bool = Query(default=False),
    settings: Settings = Depends(get_settings),
) -> LiveEventsResponse:
    """Return consumer health plus recent PostgreSQL change events and ingested Pub/Sub messages."""
    consumer = get_pubsub_consumer_manager().get_status(settings)
    if not is_database_configured(settings):
        return LiveEventsResponse(
            consumer=consumer,
            recent_change_events=[],
            recent_processed_messages=[],
        )

    changes = list_change_history(
        settings=settings,
        limit=limit,
        offset=0,
        project_id=project_id,
        scan_type=None if include_scans else "realtime_event",
    )
    with database_session(settings) as session:
        stmt = select(ProcessedPubSubEvent)
        if project_id:
            stmt = stmt.where(ProcessedPubSubEvent.project_id == project_id.strip())
        rows = list(
            session.scalars(
                stmt.order_by(desc(ProcessedPubSubEvent.processed_at)).limit(limit)
            ).all()
        )
        processed_items = [
            ProcessedEventItem(
                id=row.id,
                pubsub_message_id=row.pubsub_message_id,
                event_source=row.event_source,
                project_id=row.project_id,
                resource_name=row.resource_name,
                event_timestamp=row.event_timestamp,
                processing_status=row.processing_status,
                change_event_id=row.change_event_id,
                detail=row.detail,
                processed_at=row.processed_at,
            )
            for row in rows
        ]

    return LiveEventsResponse(
        consumer=consumer,
        recent_change_events=changes.items,
        recent_processed_messages=processed_items,
    )
