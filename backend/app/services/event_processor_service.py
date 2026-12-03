"""Phase 3 idempotent Pub/Sub event processor with DB deduplication and cache invalidation."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from typing import Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.config import Settings
from app.db.models import AuditActorCorrelation, ProcessedPubSubEvent
from app.db.session import database_session
from app.schemas.events import NormalizedAssetFeedEvent, NormalizedAuditLogEvent
from app.services.event_parser_service import (
    MalformedPubSubEventError,
    parse_pubsub_event_payload,
)
from app.services.gcp_inventory_service import clear_inventory_cache
from app.services.snapshot_comparison_service import (
    _get_project_lock,
    apply_single_resource_event_in_session,
    backfill_actor_for_audit_event,
)

logger = logging.getLogger(__name__)


@dataclass
class EventProcessOutcome:
    """Processing disposition returned to the Pub/Sub pull consumer."""

    should_ack: bool
    status: str  # PROCESSED | DUPLICATE | MALFORMED | IGNORED_STALE | CORRELATED | NO_CHANGE | RETRY
    event_source: str
    change_event_id: Optional[str] = None
    actor_correlated: bool = False
    detail: Optional[str] = None


def _is_duplicate_message(
    session,
    dedup_key: str,
    pubsub_message_id: str,
) -> bool:
    existing = session.scalar(
        select(ProcessedPubSubEvent.id)
        .where(
            (ProcessedPubSubEvent.dedup_key == dedup_key)
            | (ProcessedPubSubEvent.pubsub_message_id == pubsub_message_id)
        )
        .limit(1)
    )
    return existing is not None


def _record_malformed_ledger(
    settings: Settings,
    pubsub_message_id: str,
    reason: str,
) -> None:
    now_ts = datetime.now(timezone.utc)
    dedup_key = f"malformed:{pubsub_message_id}"
    try:
        with database_session(settings) as session:
            if _is_duplicate_message(session, dedup_key, pubsub_message_id):
                return
            session.add(
                ProcessedPubSubEvent(
                    dedup_key=dedup_key,
                    pubsub_message_id=pubsub_message_id,
                    event_source="MALFORMED",
                    project_id=None,
                    resource_name=None,
                    event_timestamp=None,
                    processing_status="MALFORMED",
                    change_event_id=None,
                    detail=reason[:500],
                    processed_at=now_ts,
                )
            )
    except Exception as exc:
        logger.warning("Failed saving malformed message ledger entry: %s", type(exc).__name__)


def process_pubsub_message(
    settings: Settings,
    raw_data: bytes,
    pubsub_message_id: str,
    publish_time: Optional[datetime] = None,
) -> EventProcessOutcome:
    """Parse, deduplicate, persist, classify, and invalidate caches for a Pub/Sub message."""
    default_project = settings.gcp_project_id.strip() or None
    try:
        parsed = parse_pubsub_event_payload(
            raw_data=raw_data,
            pubsub_message_id=pubsub_message_id,
            publish_time=publish_time,
            default_project_id=default_project,
        )
    except MalformedPubSubEventError as exc:
        logger.warning(
            "Discarding malformed Pub/Sub message '%s': %s",
            pubsub_message_id,
            exc,
        )
        _record_malformed_ledger(settings, pubsub_message_id, str(exc))
        return EventProcessOutcome(
            should_ack=True,
            status="MALFORMED",
            event_source="MALFORMED",
            detail=str(exc),
        )

    now_ts = datetime.now(timezone.utc)
    lock_key = parsed.project_id
    cache_dirty = False

    with _get_project_lock(lock_key):
        try:
            with database_session(settings) as session:
                if _is_duplicate_message(session, parsed.dedup_key, pubsub_message_id):
                    return EventProcessOutcome(
                        should_ack=True,
                        status="DUPLICATE",
                        event_source=parsed.event_source.value,
                        detail="Duplicate Pub/Sub message already persisted.",
                    )

                if isinstance(parsed, NormalizedAssetFeedEvent):
                    status_code, change_event_id = apply_single_resource_event_in_session(
                        session=session,
                        project_id=parsed.project_id,
                        resource_name=parsed.resource_name,
                        display_name=parsed.display_name,
                        asset_type=parsed.asset_type,
                        location=parsed.location,
                        state=parsed.state,
                        labels=parsed.labels,
                        network_tags=parsed.network_tags,
                        attributes=parsed.attributes,
                        iam_bindings=parsed.iam_bindings,
                        has_resource_payload=parsed.has_resource_payload,
                        has_iam_policy_payload=parsed.has_iam_policy_payload,
                        deleted=parsed.deleted,
                        event_ts=parsed.event_timestamp,
                        scan_mode=settings.gcp_inventory_mode.strip().lower() or "real",
                        event_source=parsed.event_source.value,
                    )
                    if change_event_id is not None:
                        cache_dirty = True

                    session.add(
                        ProcessedPubSubEvent(
                            dedup_key=parsed.dedup_key,
                            pubsub_message_id=pubsub_message_id,
                            event_source=parsed.event_source.value,
                            project_id=parsed.project_id,
                            resource_name=parsed.resource_name,
                            event_timestamp=parsed.event_timestamp,
                            processing_status=status_code,
                            change_event_id=change_event_id,
                            detail=f"Asset Feed {status_code}",
                            processed_at=now_ts,
                        )
                    )
                    outcome = EventProcessOutcome(
                        should_ack=True,
                        status=status_code,
                        event_source=parsed.event_source.value,
                        change_event_id=change_event_id,
                        detail=f"{parsed.resource_name} -> {status_code}",
                    )
                else:
                    assert isinstance(parsed, NormalizedAuditLogEvent)
                    matched_change_id = backfill_actor_for_audit_event(
                        session=session,
                        project_id=parsed.project_id,
                        resource_name=parsed.resource_name,
                        actor_email=parsed.actor_email,
                        audit_ts=parsed.event_timestamp,
                    )
                    session.add(
                        AuditActorCorrelation(
                            dedup_key=parsed.dedup_key,
                            project_id=parsed.project_id,
                            resource_name=parsed.resource_name,
                            actor_email=parsed.actor_email,
                            method_name=parsed.method_name,
                            service_name=parsed.service_name,
                            audit_timestamp=parsed.event_timestamp,
                            matched_change_event_id=matched_change_id,
                            created_at=now_ts,
                        )
                    )
                    ledger_status = "CORRELATED" if matched_change_id else "PROCESSED"
                    session.add(
                        ProcessedPubSubEvent(
                            dedup_key=parsed.dedup_key,
                            pubsub_message_id=pubsub_message_id,
                            event_source=parsed.event_source.value,
                            project_id=parsed.project_id,
                            resource_name=parsed.resource_name,
                            event_timestamp=parsed.event_timestamp,
                            processing_status=ledger_status,
                            change_event_id=matched_change_id,
                            detail=parsed.method_name or "Audit Log processed",
                            processed_at=now_ts,
                        )
                    )
                    outcome = EventProcessOutcome(
                        should_ack=True,
                        status=ledger_status,
                        event_source=parsed.event_source.value,
                        change_event_id=matched_change_id,
                        actor_correlated=matched_change_id is not None,
                        detail=parsed.method_name,
                    )
        except IntegrityError:
            # Concurrent duplicate delivery hit unique constraint safely.
            return EventProcessOutcome(
                should_ack=True,
                status="DUPLICATE",
                event_source=parsed.event_source.value,
                detail="Concurrent duplicate suppressed by unique constraint.",
            )
        except Exception as exc:
            logger.error(
                "Transient failure processing Pub/Sub message '%s': %s",
                pubsub_message_id,
                type(exc).__name__,
            )
            return EventProcessOutcome(
                should_ack=False,
                status="RETRY",
                event_source=parsed.event_source.value,
                detail=f"Transient processing error ({type(exc).__name__}); NACKed for retry.",
            )

    if cache_dirty:
        clear_inventory_cache()

    return outcome
