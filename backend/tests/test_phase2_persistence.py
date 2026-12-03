"""Phase 2 PostgreSQL persistence, Alembic migration, snapshot diff, and history API tests.

All tests execute strictly against the dedicated TEST_DATABASE_URL (cloudchangeguard_test).
Production cloudchangeguard data is never modified or truncated.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from google.api_core import exceptions as google_exceptions
import pytest
from sqlalchemy import inspect, text

from app.core.config import Settings, get_settings
from app.db.session import (
    check_database_health,
    get_engine_and_sessionmaker,
    mask_database_url,
    reset_database_engine,
)
from app.main import app
from app.services.gcp_inventory_service import (
    clear_inventory_cache,
    reset_gcp_client_cache,
)
from app.services.remediation_service import clear_remediation_history
from app.services.settings_service import clear_runtime_settings_state
from tests.conftest import TEST_DB_URL

if not TEST_DB_URL:
    pytest.skip(
        "TEST_DATABASE_URL is not configured; skipping PostgreSQL Phase 2 integration tests.",
        allow_module_level=True,
    )

client = TestClient(app)
BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _alembic_cfg() -> Config:
    cfg = Config(str(BACKEND_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", TEST_DB_URL)
    return cfg


def _test_settings(
    project_id: str = "test-gcp-project-phase2",
    mode: str = "real",
    ttl_seconds: int = 300,
) -> Settings:
    return Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode=mode,
        inventory_cache_ttl_seconds=ttl_seconds,
        database_url=TEST_DB_URL,
        test_database_url=TEST_DB_URL,
    )


def _clean_test_tables(settings: Settings) -> None:
    engine, _ = get_engine_and_sessionmaker(settings)
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE TABLE change_events, resource_snapshots, attack_paths, "
                "security_findings, cloud_resources, scan_runs, policy_configurations CASCADE"
            )
        )


@pytest.fixture(scope="module", autouse=True)
def _migrate_dedicated_test_db() -> None:
    """Run Alembic migrations against the dedicated TEST_DATABASE_URL only."""
    assert "test" in TEST_DB_URL.lower(), "Refusing to migrate non-test database URL!"
    cfg = _alembic_cfg()
    command.upgrade(cfg, "head")
    yield
    reset_database_engine()


@pytest.fixture(autouse=True)
def _reset_test_state() -> None:
    settings = _test_settings()
    _clean_test_tables(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    clear_inventory_cache()
    reset_gcp_client_cache()
    clear_runtime_settings_state()
    clear_remediation_history()
    yield
    app.dependency_overrides.clear()
    clear_inventory_cache()
    reset_gcp_client_cache()
    clear_runtime_settings_state()
    clear_remediation_history()
    reset_database_engine()


def _make_bucket_asset(
    name: str = "//storage.googleapis.com/demo-bucket",
    display_name: str = "demo-bucket",
    ubla_enabled: bool = True,
    pap: str = "enforced",
    extra_secret: str | None = None,
) -> SimpleNamespace:
    attrs = {
        "iamConfiguration": {
            "uniformBucketLevelAccess": {"enabled": ubla_enabled},
            "publicAccessPrevention": pap,
        }
    }
    if extra_secret is not None:
        attrs["access_token"] = extra_secret
        attrs["nested"] = {"private_key": extra_secret}
    return SimpleNamespace(
        name=name,
        display_name=display_name,
        asset_type="storage.googleapis.com/Bucket",
        location="us-central1",
        state="",
        project="projects/123456",
        versioned_resources=[SimpleNamespace(resource=attrs)],
    )


def _make_firewall_asset(
    name: str = "//compute.googleapis.com/projects/test-gcp-project-phase2/global/firewalls/allow-ssh",
    source_ranges: list[str] | None = None,
    ports: list[str] | None = None,
) -> SimpleNamespace:
    attrs = {
        "direction": "INGRESS",
        "priority": 1000,
        "network": "projects/test-gcp-project-phase2/global/networks/default",
        "sourceRanges": source_ranges or ["10.0.0.0/8"],
        "allowed": [{"IPProtocol": "tcp", "ports": ports or ["22"]}],
    }
    return SimpleNamespace(
        name=name,
        display_name="allow-ssh",
        asset_type="compute.googleapis.com/Firewall",
        location="global",
        state="",
        project="projects/123456",
        versioned_resources=[SimpleNamespace(resource=attrs)],
    )


def _make_iam_policy(
    resource: str,
    asset_type: str,
    bindings: list[tuple[str, list[str]]],
) -> SimpleNamespace:
    return SimpleNamespace(
        resource=resource,
        asset_type=asset_type,
        project="projects/test-gcp-project-phase2",
        policy=SimpleNamespace(
            bindings=[
                SimpleNamespace(role=role, members=members)
                for role, members in bindings
            ]
        ),
    )


def test_database_health_and_url_masking() -> None:
    """PostgreSQL health check succeeds cleanly and masks credentials."""
    settings = _test_settings()
    health = check_database_health(settings)
    assert health["configured"] is True
    assert health["connected"] is True
    assert health["status"] == "connected"
    assert "***" in mask_database_url(TEST_DB_URL)

    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["database"]["connected"] is True


def test_alembic_migration_tables_and_downgrade_upgrade_cycle() -> None:
    """Alembic creates all seven required tables and supports clean upgrade/downgrade."""
    settings = _test_settings()
    engine, _ = get_engine_and_sessionmaker(settings)
    expected = {
        "scan_runs",
        "cloud_resources",
        "resource_snapshots",
        "change_events",
        "security_findings",
        "attack_paths",
        "policy_configurations",
    }
    inspector = inspect(engine)
    assert expected.issubset(set(inspector.get_table_names()))

    cfg = _alembic_cfg()
    command.downgrade(cfg, "base")
    reset_database_engine()
    engine, _ = get_engine_and_sessionmaker(settings)
    assert not expected.intersection(set(inspect(engine).get_table_names()))

    command.upgrade(cfg, "head")
    reset_database_engine()
    engine, _ = get_engine_and_sessionmaker(settings)
    assert expected.issubset(set(inspect(engine).get_table_names()))


def test_snapshot_lifecycle_created_modified_deleted_sanitization_and_duplicate_suppression() -> None:
    """Verify CREATED, MODIFIED, DELETED, sanitization, JSONB, classification, and duplicate suppression."""
    bucket_name = "//storage.googleapis.com/demo-bucket"
    fw_name = "//compute.googleapis.com/projects/test-gcp-project-phase2/global/firewalls/allow-ssh"

    # Scan 1: Clean bucket + clean firewall -> CREATED events classified as INFORMATIONAL (never blind SAFE)
    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = [
        # Scan 1
        iter([
            _make_bucket_asset(ubla_enabled=True, pap="enforced", extra_secret="super-secret-value-123"),
            _make_firewall_asset(source_ranges=["10.0.0.0/8"], ports=["22"]),
        ]),
        # Scan 2: Identical configuration -> no duplicate change events
        iter([
            _make_bucket_asset(ubla_enabled=True, pap="enforced", extra_secret="super-secret-value-123"),
            _make_firewall_asset(source_ranges=["10.0.0.0/8"], ports=["22"]),
        ]),
        # Scan 3: Firewall opened to 0.0.0.0/0 (RISKY) & bucket gains public allUsers IAM (RISKY)
        iter([
            _make_bucket_asset(ubla_enabled=True, pap="enforced"),
            _make_firewall_asset(source_ranges=["0.0.0.0/0"], ports=["22"]),
        ]),
        # Scan 4: Public IAM removed from bucket -> SAFE; firewall deleted while risky -> SAFE
        iter([
            _make_bucket_asset(ubla_enabled=True, pap="enforced"),
        ]),
    ]
    mock_client.search_all_iam_policies.side_effect = [
        iter([]),
        iter([]),
        iter([
            _make_iam_policy(
                bucket_name,
                "storage.googleapis.com/Bucket",
                [("roles/storage.objectViewer", ["allUsers"])],
            )
        ]),
        iter([]),
    ]

    with patch(
        "app.services.gcp_inventory_service.google.auth.default",
        return_value=(MagicMock(), "test-gcp-project-phase2"),
    ), patch(
        "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
        return_value=mock_client,
    ):
        r1 = client.get("/api/v1/security/findings?refresh=true")
        assert r1.status_code == 200

        # Also verify Attack Paths attaches cleanly using Phase 1 cache without extra GCP calls
        ap1 = client.get("/api/v1/security/attack-paths")
        assert ap1.status_code == 200
        assert ap1.json()["cache_status"] == "hit"

        # Scan 2: Same config -> 0 new change events
        r2 = client.get("/api/v1/security/findings?refresh=true")
        assert r2.status_code == 200

        # Scan 3: Risky modifications
        r3 = client.get("/api/v1/security/findings?refresh=true")
        assert r3.status_code == 200

        # Scan 4: Hardening + deletion
        r4 = client.get("/api/v1/security/findings?refresh=true")
        assert r4.status_code == 200

    scans_resp = client.get("/api/v1/scans/history?project_id=test-gcp-project-phase2")
    assert scans_resp.status_code == 200
    scans_data = scans_resp.json()
    assert scans_data["total"] == 4
    # Scan 2 had identical config -> 0 change events
    counts_by_idx = [item["change_event_count"] for item in reversed(scans_data["items"])]
    assert counts_by_idx == [2, 0, 2, 2]

    history_resp = client.get("/api/v1/changes/history?project_id=test-gcp-project-phase2&limit=50")
    assert history_resp.status_code == 200
    events = history_resp.json()["items"]
    assert len(events) == 6

    created_events = [e for e in events if e["action"] == "CREATED"]
    assert len(created_events) == 2
    assert all(e["classification"] == "INFORMATIONAL" for e in created_events)

    risky_mods = [e for e in events if e["action"] == "MODIFIED" and e["classification"] == "RISKY"]
    assert len(risky_mods) == 2
    assert all(e["risk_delta"] > 0 for e in risky_mods)

    safe_events = [e for e in events if e["classification"] == "SAFE"]
    assert len(safe_events) == 2
    assert {e["action"] for e in safe_events} == {"MODIFIED", "DELETED"}

    # Check detail endpoint + secret sanitization + JSONB round-trip
    bucket_created = next(e for e in created_events if e["resource_name"] == bucket_name)
    detail_resp = client.get(f"/api/v1/changes/events/{bucket_created['id']}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["before_state"] is None
    assert detail["after_state"]["attributes"]["access_token"] == "[REDACTED]"
    assert detail["after_state"]["attributes"]["nested"]["private_key"] == "[REDACTED]"
    assert "super-secret-value-123" not in detail_resp.text


def test_failed_scan_does_not_mark_resources_deleted() -> None:
    """Failed scans record failed scan_runs rows and preserve active cloud_resources."""
    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = [
        iter([_make_bucket_asset()]),
        google_exceptions.PermissionDenied("Temporary permission error"),
    ]

    with patch(
        "app.services.gcp_inventory_service.google.auth.default",
        return_value=(MagicMock(), "test-gcp-project-phase2"),
    ), patch(
        "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
        return_value=mock_client,
    ):
        ok_resp = client.get("/api/v1/inventory?refresh=true")
        assert ok_resp.status_code == 200

        fail_resp = client.get("/api/v1/inventory?refresh=true")
        assert fail_resp.status_code == 403

    scans = client.get("/api/v1/scans/history?status=failed").json()
    assert scans["total"] == 1
    assert scans["items"][0]["status"] == "failed"

    deleted_events = client.get("/api/v1/changes/history?action=DELETED").json()
    assert deleted_events["total"] == 0


def test_history_filtering_pagination_and_backend_restart_persistence() -> None:
    """Change history, scan history, resolved findings, and policies survive backend restart."""
    bucket_name = "//storage.googleapis.com/demo-bucket"
    fw_name = "//compute.googleapis.com/projects/test-gcp-project-phase2/global/firewalls/allow-ssh"

    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = [
        iter([
            _make_bucket_asset(),
            _make_firewall_asset(source_ranges=["0.0.0.0/0"], ports=["22"]),
        ]),
        iter([
            _make_bucket_asset(),
            _make_firewall_asset(source_ranges=["10.0.0.0/8"], ports=["22"]),
        ]),
    ]
    mock_client.search_all_iam_policies.side_effect = [iter([]), iter([])]

    with patch(
        "app.services.gcp_inventory_service.google.auth.default",
        return_value=(MagicMock(), "test-gcp-project-phase2"),
    ), patch(
        "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
        return_value=mock_client,
    ):
        assert client.get("/api/v1/security/findings?refresh=true").status_code == 200
        assert client.get("/api/v1/security/findings?refresh=true").status_code == 200

    # Persist custom security policy thresholds
    put_resp = client.put(
        "/api/v1/settings/security-policies",
        json={
            "policy_block_on_new_critical_finding": False,
            "policy_block_on_risk_delta": 55,
            "policy_block_on_confirmed_path_score": 85,
            "policy_warn_on_noncritical_finding": True,
            "policy_warn_on_incomplete_data": True,
            "policy_warn_min_path_score": 45,
        },
    )
    assert put_resp.status_code == 200
    assert put_resp.json()["persistence_mode"] == "postgresql"

    # Simulate full backend restart: wipe all in-memory caches, engine pool, and runtime overrides
    reset_database_engine()
    clear_inventory_cache()
    reset_gcp_client_cache()
    clear_runtime_settings_state()
    clear_remediation_history()

    # Query persisted endpoints after restart
    scans_after = client.get("/api/v1/scans/history?limit=1&offset=0").json()
    assert scans_after["total"] == 2
    assert len(scans_after["items"]) == 1

    latest_scan_id = scans_after["items"][0]["id"]
    scan_detail = client.get(f"/api/v1/scans/{latest_scan_id}").json()
    assert scan_detail["scan"]["id"] == latest_scan_id
    assert scan_detail["resolved_finding_count"] == 1

    # Filter by action, classification, resource_name, and date range
    filtered = client.get(
        "/api/v1/changes/history",
        params={
            "project_id": "test-gcp-project-phase2",
            "resource_name": "allow-ssh",
            "action": "MODIFIED",
            "classification": "SAFE",
            "start_date": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
            "end_date": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        },
    ).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["resource_name"] == fw_name

    # Policies survived restart
    settings_after = client.get("/api/v1/settings").json()
    assert settings_after["persistence_mode"] == "postgresql"
    assert settings_after["is_modified_from_defaults"] is True
    assert settings_after["security_policies"]["policy_block_on_risk_delta"] == 55
    assert settings_after["cloud_provider"]["last_successful_inventory_scan"] is not None

    # Recommendations sees persisted RESOLVED finding across restart
    mock_client_after = MagicMock()
    mock_client_after.search_all_resources.return_value = iter([
        _make_bucket_asset(),
        _make_firewall_asset(source_ranges=["10.0.0.0/8"], ports=["22"]),
    ])
    mock_client_after.search_all_iam_policies.return_value = iter([])
    with patch(
        "app.services.gcp_inventory_service.google.auth.default",
        return_value=(MagicMock(), "test-gcp-project-phase2"),
    ), patch(
        "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
        return_value=mock_client_after,
    ):
        recs = client.get("/api/v1/recommendations").json()
        assert recs["summary"]["resolved_count"] >= 1
        resolved_recs = [r for r in recs["recommendations"] if r["remediation_status"] == "RESOLVED"]
        assert any(r["finding_id"] == "CCG-NET-001" for r in resolved_recs)
