"""Phase 3 ADC-authenticated Google Cloud Pub/Sub pull consumer manager."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
from threading import Event, Lock, Thread
from typing import Any, Dict, List, Optional

from google.api_core import exceptions as google_exceptions
import google.auth
from google.auth import exceptions as auth_exceptions
from google.cloud import pubsub_v1
from sqlalchemy import func, select

from app.core.config import Settings
from app.db.models import ProcessedPubSubEvent
from app.db.session import database_session, is_database_configured
from app.schemas.events import ConsumerStatusResponse
from app.services.event_processor_service import process_pubsub_message

logger = logging.getLogger(__name__)


@dataclass
class _ConsumerMetrics:
    running: bool = False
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


class PubSubConsumerManager:
    """Thread-safe singleton managing a single background Pub/Sub pull loop."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._stop_event = Event()
        self._thread: Optional[Thread] = None
        self._client: Optional[pubsub_v1.SubscriberClient] = None
        self._metrics = _ConsumerMetrics()

    def _build_subscriber_client(self) -> pubsub_v1.SubscriberClient:
        credentials, _ = google.auth.default()
        return pubsub_v1.SubscriberClient(credentials=credentials)

    def _close_client(self) -> None:
        client = self._client
        self._client = None
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    def _get_or_create_client(self) -> pubsub_v1.SubscriberClient:
        if self._client is None:
            self._client = self._build_subscriber_client()
        return self._client

    def pull_once(self, settings: Settings) -> Dict[str, Any]:
        """Execute one bounded Pub/Sub pull batch, persist events, and ACK/NACK safely."""
        subscription = settings.pubsub_subscription.strip()
        max_messages = max(1, int(settings.pubsub_max_messages))
        now_ts = datetime.now(timezone.utc)

        with self._lock:
            self._metrics.last_poll_at = now_ts

        try:
            client = self._get_or_create_client()
            response = client.pull(
                request={"subscription": subscription, "max_messages": max_messages},
                timeout=5.0,
            )
        except google_exceptions.DeadlineExceeded:
            # Normal timeout when subscription queue is empty.
            with self._lock:
                self._metrics.last_error = None
            return {"received": 0, "acked": 0, "nacked": 0}
        except (auth_exceptions.DefaultCredentialsError, auth_exceptions.RefreshError) as exc:
            self._close_client()
            err = f"ADC authentication error: {type(exc).__name__}"
            with self._lock:
                self._metrics.last_error = err
            logger.warning("Pub/Sub pull authentication issue: %s", err)
            return {"received": 0, "acked": 0, "nacked": 0, "error": err}
        except google_exceptions.GoogleAPICallError as exc:
            err = f"Pub/Sub API error ({type(exc).__name__})"
            with self._lock:
                self._metrics.last_error = err
            logger.warning("Pub/Sub pull API failure on '%s': %s", subscription, err)
            return {"received": 0, "acked": 0, "nacked": 0, "error": err}

        received_msgs = list(getattr(response, "received_messages", []) or [])
        with self._lock:
            self._metrics.last_error = None

        if not received_msgs:
            return {"received": 0, "acked": 0, "nacked": 0}

        ack_ids: List[str] = []
        nack_ids: List[str] = []

        for received in received_msgs:
            msg = received.message
            msg_id = str(getattr(msg, "message_id", "") or "")
            raw_data = bytes(getattr(msg, "data", b"") or b"")
            pub_time = getattr(msg, "publish_time", None)

            outcome = process_pubsub_message(
                settings=settings,
                raw_data=raw_data,
                pubsub_message_id=msg_id,
                publish_time=pub_time,
            )

            with self._lock:
                self._metrics.messages_received += 1
                self._metrics.last_event_at = datetime.now(timezone.utc)
                if outcome.status == "DUPLICATE":
                    self._metrics.duplicates_skipped += 1
                elif outcome.status == "MALFORMED":
                    self._metrics.malformed_count += 1
                elif outcome.status == "RETRY":
                    self._metrics.retry_count += 1
                else:
                    self._metrics.messages_processed += 1

                if outcome.event_source in {"ASSET_RESOURCE_FEED", "ASSET_IAM_FEED"}:
                    self._metrics.asset_feed_events += 1
                elif outcome.event_source == "AUDIT_LOG":
                    self._metrics.audit_log_events += 1
                if outcome.actor_correlated:
                    self._metrics.actor_correlations_matched += 1

            if outcome.should_ack:
                ack_ids.append(received.ack_id)
            else:
                nack_ids.append(received.ack_id)

        if ack_ids:
            try:
                client.acknowledge(
                    request={"subscription": subscription, "ack_ids": ack_ids}
                )
            except google_exceptions.GoogleAPICallError as exc:
                logger.warning("Pub/Sub acknowledge failed (%s); messages will redeliver.", type(exc).__name__)

        if nack_ids:
            try:
                client.modify_ack_deadline(
                    request={
                        "subscription": subscription,
                        "ack_ids": nack_ids,
                        "ack_deadline_seconds": 0,
                    }
                )
            except google_exceptions.GoogleAPICallError as exc:
                logger.warning("Pub/Sub modify_ack_deadline failed (%s).", type(exc).__name__)

        return {
            "received": len(received_msgs),
            "acked": len(ack_ids),
            "nacked": len(nack_ids),
        }

    def _run_loop(self, settings: Settings) -> None:
        logger.info(
            "Started Pub/Sub pull consumer on '%s' (max_messages=%d).",
            settings.pubsub_subscription,
            settings.pubsub_max_messages,
        )
        interval = max(0.5, float(settings.pubsub_pull_interval_seconds))
        while not self._stop_event.is_set():
            result = self.pull_once(settings)
            if result.get("received", 0) > 0:
                # Drain queued bursts immediately before sleeping.
                continue
            self._stop_event.wait(timeout=interval)

        self._close_client()
        with self._lock:
            self._metrics.running = False
        logger.info("Stopped Pub/Sub pull consumer cleanly.")

    def start(self, settings: Settings) -> bool:
        """Start background consumer if enabled, DB configured, and not already running."""
        if not settings.pubsub_enabled or not is_database_configured(settings):
            return False
        if not settings.pubsub_subscription.strip():
            with self._lock:
                self._metrics.last_error = "PUBSUB_SUBSCRIPTION is empty."
            return False

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop_event.clear()
            self._metrics.running = True
            self._metrics.last_error = None
            thread = Thread(
                target=self._run_loop,
                args=(settings,),
                name="ccg-pubsub-consumer",
                daemon=True,
            )
            self._thread = thread
            thread.start()
            return True

    def stop(self, timeout_seconds: float = 6.0) -> None:
        """Signal graceful shutdown and wait for consumer thread to finish."""
        with self._lock:
            thread = self._thread
            self._stop_event.set()
            self._metrics.running = False

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_seconds)

        with self._lock:
            if thread is not None and self._thread is thread and not thread.is_alive():
                self._thread = None
        self._close_client()

    def reset_for_tests(self) -> None:
        """Stop any running consumer and clear in-memory counters (for tests)."""
        self.stop(timeout_seconds=2.0)
        with self._lock:
            self._metrics = _ConsumerMetrics()

    def get_status(self, settings: Settings) -> ConsumerStatusResponse:
        persisted_count = 0
        if is_database_configured(settings):
            try:
                with database_session(settings) as session:
                    persisted_count = int(
                        session.scalar(select(func.count(ProcessedPubSubEvent.id))) or 0
                    )
            except Exception:
                persisted_count = 0

        with self._lock:
            m = self._metrics
            return ConsumerStatusResponse(
                enabled=bool(settings.pubsub_enabled),
                running=m.running,
                subscription=settings.pubsub_subscription,
                max_messages=max(1, int(settings.pubsub_max_messages)),
                last_poll_at=m.last_poll_at,
                last_event_at=m.last_event_at,
                last_error=m.last_error,
                messages_received=m.messages_received,
                messages_processed=m.messages_processed,
                duplicates_skipped=m.duplicates_skipped,
                malformed_count=m.malformed_count,
                retry_count=m.retry_count,
                asset_feed_events=m.asset_feed_events,
                audit_log_events=m.audit_log_events,
                actor_correlations_matched=m.actor_correlations_matched,
                persisted_processed_events=persisted_count,
            )


_CONSUMER_MANAGER = PubSubConsumerManager()


def get_pubsub_consumer_manager() -> PubSubConsumerManager:
    """Return process-wide singleton Pub/Sub consumer manager."""
    return _CONSUMER_MANAGER
