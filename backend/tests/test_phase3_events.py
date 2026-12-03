"""Phase 3 tests for Pub/Sub event parsing, deduplication, ordering, actor attribution, and retries.

PostgreSQL persistence tests execute strictly against TEST_DATABASE_URL (cloudchangeguard_test).
"""

from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.db.session import get_engine_and_sessionmaker, reset_database_engine
from app.main import app
from app.schemas.events import EventSourceType
from app.services.event_parser_service import (
    MalformedPubSubEventError,
    parse_pubsub_event_payload,
)
from app.services.event_processor_service import process_pubsub_message
from app.services.gcp_inventory_service import (
    clear_inventory_cache,
    collect_project_inventory,
)
from app.services.pubsub_consumer_service import PubSubConsumerManager
from tests.conftest import TEST_DB_URL

if not TEST_DB_URL:
    pytest.skip(
        "TEST_DATABASE_URL is not configured; skipping Phase 3 PostgreSQL tests.",
        allow_module_level=True,
    )

client = TestClient(app)


def _test_settings(
    project_id: str = "cloudguardchange-516413",
    pubsub_enabled: bool = False,
) -> Settings:
    return Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode="mock",
        database_url=TEST_DB_URL,
        test_database_url=TEST_DB_URL,
        pubsub_enabled=pubsub_enabled,
        pubsub_subscription="projects/cloudguardchange-516413/subscriptions/ccg-asset-events-sub",
        pubsub_max_messages=10,
    )


def _truncate_test_tables(settings: Settings) -> None:
    engine, _ = get_engine_and_sessionmaker(settings)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE audit_actor_correlations, processed_pubsub_events, "
                "change_events, resource_snapshots, attack_paths, security_findings, "
                "cloud_resources, scan_runs, policy_configurations CASCADE"
            )
        )


@pytest.fixture(autouse=True)
def _reset_phase3_test_env() -> None:
    from alembic import command
    from alembic.config import Config
    from pathlib import Path

    backend_root = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", TEST_DB_URL)
    command.upgrade(cfg, "head")

    settings = _test_settings()
    _truncate_test_tables(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    clear_inventory_cache()
    yield
    app.dependency_overrides.clear()
    clear_inventory_cache()
    reset_database_engine()


def _bucket_resource_feed_bytes(
    bucket: str = "ccg-demo-bucket",
    pap: str = "inherited",
    ubla: bool = False,
    window_start: str = "2026-12-02T13:10:00Z",
    deleted: bool = False,
    extra_secret: str | None = None,
) -> bytes:
    data: dict = {
        "name": bucket,
        "location": "US",
        "iamConfiguration": {
            "publicAccessPrevention": pap,
            "uniformBucketLevelAccess": {"enabled": ubla},
        },
    }
    if extra_secret:
        data["private_key"] = extra_secret
    payload = {
        "window": {"startTime": window_start},
        "deleted": deleted,
        "asset": {
            "name": f"//storage.googleapis.com/{bucket}",
            "assetType": "storage.googleapis.com/Bucket",
            "ancestors": ["projects/73660426697"],
            "resource": {
                "location": "US",
                "parent": "//cloudresourcemanager.googleapis.com/projects/73660426697",
                "data": data,
            },
        },
    }
    return json.dumps(payload).encode("utf-8")


def _bucket_iam_feed_bytes(
    bucket: str = "ccg-demo-bucket",
    members: list[str] | None = None,
    window_start: str = "2026-12-02T13:10:05Z",
) -> bytes:
    payload = {
        "window": {"startTime": window_start},
        "asset": {
            "name": f"//storage.googleapis.com/{bucket}",
            "assetType": "storage.googleapis.com/Bucket",
            "ancestors": ["projects/73660426697"],
            "iamPolicy": {
                "bindings": [
                    {
                        "role": "roles/storage.objectViewer",
                        "members": members or ["allUsers"],
                    }
                ]
            },
        },
    }
    return json.dumps(payload).encode("utf-8")


def _audit_log_bytes(
    resource_name: str = "projects/_/buckets/ccg-demo-bucket",
    actor_email: str = "security-admin@example.com",
    method_name: str = "storage.setIamPermissions",
    timestamp: str = "2026-12-02T13:10:04Z",
    insert_id: str = "audit-insert-1",
) -> bytes:
    payload = {
        "insertId": insert_id,
        "logName": "projects/cloudguardchange-516413/logs/cloudaudit.googleapis.com%2Factivity",
        "timestamp": timestamp,
        "resource": {
            "type": "gcs_bucket",
            "labels": {"project_id": "cloudguardchange-516413"},
        },
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": "storage.googleapis.com",
            "methodName": method_name,
            "resourceName": resource_name,
            "authenticationInfo": {"principalEmail": actor_email},
            "request": {"access_token": "secret-token-never-store"},
        },
    }
    return json.dumps(payload).encode("utf-8")


def test_parsers_handle_asset_feed_and_audit_log_and_sanitize_secrets() -> None:
    """Parse Cloud Asset resource/IAM feeds and Cloud Audit Logs independently with redaction."""
    raw_asset = _bucket_resource_feed_bytes(extra_secret="raw-private-key-999")
    parsed_asset = parse_pubsub_event_payload(
        raw_data=raw_asset,
        pubsub_message_id="msg-asset-1",
        default_project_id="cloudguardchange-516413",
    )
    assert parsed_asset.event_source == EventSourceType.ASSET_RESOURCE_FEED
    assert parsed_asset.project_id == "cloudguardchange-516413"
    assert parsed_asset.attributes["private_key"] == "[REDACTED]"

    raw_iam = _bucket_iam_feed_bytes(members=["allUsers"])
    parsed_iam = parse_pubsub_event_payload(
        raw_data=raw_iam,
        pubsub_message_id="msg-iam-1",
        default_project_id="cloudguardchange-516413",
    )
    assert parsed_iam.event_source == EventSourceType.ASSET_IAM_FEED
    assert parsed_iam.iam_bindings == [
        {"role": "roles/storage.objectViewer", "members": ["allUsers"]}
    ]

    raw_audit = _audit_log_bytes()
    parsed_audit = parse_pubsub_event_payload(
        raw_data=raw_audit,
        pubsub_message_id="msg-audit-1",
        default_project_id="cloudguardchange-516413",
    )
    assert parsed_audit.event_source == EventSourceType.AUDIT_LOG
    assert parsed_audit.actor_email == "security-admin@example.com"
    assert parsed_audit.method_name == "storage.setIamPermissions"


def test_malformed_messages_rejected_without_crashing() -> None:
    """Empty, non-JSON, or unrecognized event payloads raise MalformedPubSubEventError."""
    for bad in [b"", b"not-json", b"[]", json.dumps({"hello": "world"}).encode("utf-8")]:
        with pytest.raises(MalformedPubSubEventError):
            parse_pubsub_event_payload(bad, pubsub_message_id="bad-1")


def test_dedup_out_of_order_actor_correlation_and_cache_invalidation() -> None:
    """Verify dedup, stale out-of-order protection, actor backfill, and cache clearing."""
    settings = _test_settings()

    # Warm Phase 1 cache first so we verify event ingestion invalidates it cleanly.
    warm_inv = collect_project_inventory(settings)
    assert warm_inv.cache_status == "miss"
    assert collect_project_inventory(settings).cache_status == "hit"

    # 1. Resource feed arrives first (compliant bucket CREATED -> INFORMATIONAL, cache cleared)
    res1 = process_pubsub_message(
        settings,
        _bucket_resource_feed_bytes(pap="enforced", ubla=True, window_start="2026-12-02T13:10:00Z"),
        pubsub_message_id="pubsub-1",
    )
    assert res1.should_ack is True
    assert res1.status == "PROCESSED"
    assert collect_project_inventory(settings).cache_status == "miss"

    # 2. Duplicate delivery (same pubsub_message_id) -> suppressed and ACKed
    dup = process_pubsub_message(
        settings,
        _bucket_resource_feed_bytes(pap="enforced", ubla=True, window_start="2026-12-02T13:10:00Z"),
        pubsub_message_id="pubsub-1",
    )
    assert dup.should_ack is True
    assert dup.status == "DUPLICATE"

    # 3. IAM feed adds allUsers -> RISKY modification while preserving resource attributes
    res_iam = process_pubsub_message(
        settings,
        _bucket_iam_feed_bytes(members=["allUsers"], window_start="2026-12-02T13:10:05Z"),
        pubsub_message_id="pubsub-2",
    )
    assert res_iam.status == "PROCESSED"

    # 4. Delayed Audit Log arrives AFTER IAM feed -> backfills actor_email on matching ChangeEvent
    res_audit = process_pubsub_message(
        settings,
        _audit_log_bytes(timestamp="2026-12-02T13:10:04Z", insert_id="ins-2"),
        pubsub_message_id="pubsub-3",
    )
    assert res_audit.should_ack is True
    assert res_audit.actor_correlated is True

    # 5. Stale out-of-order resource feed (older timestamp) -> IGNORED_STALE without rollback
    stale = process_pubsub_message(
        settings,
        _bucket_resource_feed_bytes(pap="enforced", ubla=True, window_start="2026-12-02T13:09:00Z"),
        pubsub_message_id="pubsub-4",
    )
    assert stale.should_ack is True
    assert stale.status == "IGNORED_STALE"

    # Check persisted change history API shows actor_email and RISKY classification
    hist = client.get("/api/v1/changes/history").json()
    risky_items = [i for i in hist["items"] if i["classification"] == "RISKY"]
    assert len(risky_items) == 1
    assert risky_items[0]["actor_email"] == "security-admin@example.com"
    assert risky_items[0]["action"] == "MODIFIED"


def test_consumer_ack_malformed_and_retry_nack_behavior() -> None:
    """Consumer ACKs valid/malformed messages and NACKs transient DB errors for retry."""
    settings = _test_settings()
    manager = PubSubConsumerManager()

    valid_msg = SimpleNamespace(
        ack_id="ack-valid",
        message=SimpleNamespace(
            message_id="pull-msg-1",
            data=_bucket_resource_feed_bytes(window_start="2026-12-02T13:15:00Z"),
            publish_time=datetime.now(timezone.utc),
        ),
    )
    bad_msg = SimpleNamespace(
        ack_id="ack-bad",
        message=SimpleNamespace(
            message_id="pull-msg-bad",
            data=b"{broken-json",
            publish_time=datetime.now(timezone.utc),
        ),
    )
    retry_msg = SimpleNamespace(
        ack_id="ack-retry",
        message=SimpleNamespace(
            message_id="pull-msg-retry",
            data=_bucket_iam_feed_bytes(window_start="2026-12-02T13:15:10Z"),
            publish_time=datetime.now(timezone.utc),
        ),
    )

    mock_sub_client = MagicMock()
    mock_sub_client.pull.side_effect = [
        SimpleNamespace(received_messages=[valid_msg, bad_msg]),
        SimpleNamespace(received_messages=[retry_msg]),
    ]

    with patch.object(manager, "_build_subscriber_client", return_value=mock_sub_client):
        r1 = manager.pull_once(settings)
        assert r1 == {"received": 2, "acked": 2, "nacked": 0}
        mock_sub_client.acknowledge.assert_called_once_with(
            request={
                "subscription": settings.pubsub_subscription,
                "ack_ids": ["ack-valid", "ack-bad"],
            }
        )

        # Simulate transient DB error on second pull -> NACK (modify_ack_deadline=0)
        with patch(
            "app.services.event_processor_service.database_session",
            side_effect=RuntimeError("Simulated transient DB pool exhaustion"),
        ):
            r2 = manager.pull_once(settings)
        assert r2 == {"received": 1, "acked": 0, "nacked": 1}
        mock_sub_client.modify_ack_deadline.assert_called_once_with(
            request={
                "subscription": settings.pubsub_subscription,
                "ack_ids": ["ack-retry"],
                "ack_deadline_seconds": 0,
            }
        )

    status_resp = manager.get_status(settings)
    assert status_resp.messages_received == 3
    assert status_resp.malformed_count == 1
    assert status_resp.retry_count == 1
    assert status_resp.persisted_processed_events == 2


def test_events_monitoring_endpoints_and_disabled_default_lifespan() -> None:
    """GET /api/v1/events/consumer-status and /recent report health safely with PUBSUB_ENABLED=false."""
    settings = _test_settings(pubsub_enabled=False)
    manager = PubSubConsumerManager()
    assert manager.start(settings) is False  # Never starts when disabled

    status_resp = client.get("/api/v1/events/consumer-status")
    assert status_resp.status_code == 200
    status_json = status_resp.json()
    assert status_json["enabled"] is False
    assert status_json["running"] is False
    assert status_json["subscription"] == settings.pubsub_subscription

    recent_resp = client.get("/api/v1/events/recent")
    assert recent_resp.status_code == 200
    recent_json = recent_resp.json()
    assert "consumer" in recent_json
    assert isinstance(recent_json["recent_change_events"], list)
    assert isinstance(recent_json["recent_processed_messages"], list)
