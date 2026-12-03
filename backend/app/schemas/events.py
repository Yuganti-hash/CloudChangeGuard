"""Pydantic schemas for Phase 3 real-time Pub/Sub event ingestion and consumer status."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.persistence import ChangeEventSummary


class EventSourceType(str, Enum):
    """Supported GCP real-time event message types."""

    ASSET_RESOURCE_FEED = "ASSET_RESOURCE_FEED"
    ASSET_IAM_FEED = "ASSET_IAM_FEED"
    AUDIT_LOG = "AUDIT_LOG"


class NormalizedAssetFeedEvent(BaseModel):
    """Validated and sanitized Cloud Asset Inventory TemporalAsset feed event."""

    pubsub_message_id: str
    dedup_key: str
    event_source: EventSourceType
    project_id: str
    resource_name: str
    display_name: Optional[str] = None
    asset_type: str
    location: Optional[str] = None
    state: Optional[str] = None
    project: Optional[str] = None
    labels: Dict[str, str] = Field(default_factory=dict)
    network_tags: List[str] = Field(default_factory=list)
    attributes: Dict[str, Any] = Field(default_factory=dict)
    iam_bindings: List[Dict[str, Any]] = Field(default_factory=list)
    has_resource_payload: bool = False
    has_iam_policy_payload: bool = False
    deleted: bool = False
    event_timestamp: datetime


class NormalizedAuditLogEvent(BaseModel):
    """Validated and sanitized Cloud Audit Logs Pub/Sub sink event."""

    pubsub_message_id: str
    dedup_key: str
    event_source: EventSourceType = EventSourceType.AUDIT_LOG
    project_id: str
    resource_name: str
    actor_email: Optional[str] = None
    method_name: Optional[str] = None
    service_name: Optional[str] = None
    event_timestamp: datetime


class ConsumerStatusResponse(BaseModel):
    """Health and processing metrics for the background Pub/Sub pull consumer."""

    enabled: bool
    running: bool
    subscription: str
    max_messages: int
    auth_mode: str = "Application Default Credentials (ADC)"
    last_poll_at: Optional[datetime] = None
    last_event_at: Optional[datetime] = None
    last_error: Optional[str] = None
    messages_received: int = 0
    messages_processed: int = 0
    duplicates_skipped: int = 0
    malformed_count: int = 0
    retry_count: int = 0
    asset_feed_events: int = 0
    audit_log_events: int = 0
    actor_correlations_matched: int = 0
    persisted_processed_events: int = 0


class ProcessedEventItem(BaseModel):
    """Summary of an ingested Pub/Sub message ledger row."""

    id: str
    pubsub_message_id: str
    event_source: str
    project_id: Optional[str] = None
    resource_name: Optional[str] = None
    event_timestamp: Optional[datetime] = None
    processing_status: str
    change_event_id: Optional[str] = None
    detail: Optional[str] = None
    processed_at: datetime


class LiveEventsResponse(BaseModel):
    """Combined real-time monitoring status and recent change events payload."""

    consumer: ConsumerStatusResponse
    recent_change_events: List[ChangeEventSummary] = Field(default_factory=list)
    recent_processed_messages: List[ProcessedEventItem] = Field(default_factory=list)
