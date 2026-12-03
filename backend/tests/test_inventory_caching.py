"""Phase 1 tests for GCP client reuse, shared snapshot cache, concurrency, and refresh."""

import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from google.api_core import exceptions as google_exceptions
from google.auth import exceptions as auth_exceptions

from app.core.config import Settings, get_settings
from app.main import app
from app.services import gcp_inventory_service

client = TestClient(app)


def _override_settings(
    project_id: str = "cloudguardchange-516413",
    mode: str = "real",
    ttl_seconds: int = 300,
) -> Settings:
    settings = Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode=mode,
        inventory_cache_ttl_seconds=ttl_seconds,
    )
    app.dependency_overrides[get_settings] = lambda: settings
    return settings


def _reset_state() -> None:
    app.dependency_overrides.clear()
    gcp_inventory_service.clear_inventory_cache()
    gcp_inventory_service.reset_gcp_client_cache()


def _sample_resources():
    return [
        SimpleNamespace(
            name="//storage.googleapis.com/example-bucket",
            display_name="example-bucket",
            asset_type="storage.googleapis.com/Bucket",
            location="us-central1",
            state="",
            project="projects/123456",
            additional_attributes={},
            versioned_resources=[],
        ),
        SimpleNamespace(
            name="//compute.googleapis.com/projects/cloudguardchange-516413/zones/us-central1-a/instances/vm-1",
            display_name="vm-1",
            asset_type="compute.googleapis.com/Instance",
            location="us-central1-a",
            state="RUNNING",
            project="projects/123456",
            additional_attributes={},
            versioned_resources=[],
        ),
    ]


def _sample_iam_policies():
    return [
        SimpleNamespace(
            resource="//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413",
            asset_type="cloudresourcemanager.googleapis.com/Project",
            project="projects/123456",
            policy=SimpleNamespace(
                bindings=[
                    SimpleNamespace(
                        role="roles/viewer",
                        members=["user:alice@example.com"],
                    )
                ]
            ),
        )
    ]


def test_gcp_client_and_credentials_reused_across_cache_bypass() -> None:
    """ADC lookup and AssetServiceClient initialization run once across refreshes."""
    _reset_state()
    _override_settings(ttl_seconds=300)

    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = [
        iter(_sample_resources()),
        iter(_sample_resources()),
    ]

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ) as mock_adc, patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ) as mock_ctor:
            r1 = client.get("/api/v1/inventory")
            r2 = client.get("/api/v1/inventory")
            r3 = client.get("/api/v1/inventory?refresh=true")
    finally:
        _reset_state()

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 200
    assert r1.json()["cache_status"] == "miss"
    assert r2.json()["cache_status"] == "hit"
    assert r3.json()["cache_status"] == "bypassed"
    assert mock_adc.call_count == 1
    assert mock_ctor.call_count == 1
    assert mock_client.search_all_resources.call_count == 2


def test_shared_security_snapshot_serves_all_security_endpoints_and_inventory() -> None:
    """A single security snapshot scan populates findings, attack-paths, recommendations, and inventory cache."""
    _reset_state()
    _override_settings(ttl_seconds=300)

    mock_client = MagicMock()
    mock_client.search_all_resources.return_value = iter(_sample_resources())
    mock_client.search_all_iam_policies.return_value = iter(_sample_iam_policies())

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            findings_resp = client.get("/api/v1/security/findings")
            paths_resp = client.get("/api/v1/security/attack-paths")
            recs_resp = client.get("/api/v1/recommendations")
            inv_resp = client.get("/api/v1/inventory")
    finally:
        _reset_state()

    assert findings_resp.status_code == 200
    assert paths_resp.status_code == 200
    assert recs_resp.status_code == 200
    assert inv_resp.status_code == 200

    findings_json = findings_resp.json()
    paths_json = paths_resp.json()
    recs_json = recs_resp.json()
    inv_json = inv_resp.json()

    assert findings_json["cache_status"] == "miss"
    assert paths_json["cache_status"] == "hit"
    assert recs_json["cache_status"] == "hit"
    assert inv_json["cache_status"] == "hit"

    assert findings_json["collection_timestamp"]
    assert paths_json["collection_timestamp"] == findings_json["collection_timestamp"]
    assert recs_json["collection_timestamp"] == findings_json["collection_timestamp"]
    assert inv_json["collection_timestamp"] == findings_json["collection_timestamp"]

    assert mock_client.search_all_resources.call_count == 1
    assert mock_client.search_all_iam_policies.call_count == 1


def test_cache_expiration_triggers_fresh_collection(monkeypatch) -> None:
    """Expired cache entries trigger a fresh GCP API collection."""
    _reset_state()
    _override_settings(ttl_seconds=10)

    now = [1000.0]
    monkeypatch.setattr(gcp_inventory_service.time, "monotonic", lambda: now[0])

    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = [
        iter(_sample_resources()),
        iter(_sample_resources()),
    ]

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            first = client.get("/api/v1/inventory")
            now[0] = 1005.0
            warm = client.get("/api/v1/inventory")
            now[0] = 1011.0
            expired = client.get("/api/v1/inventory")
    finally:
        _reset_state()

    assert first.json()["cache_status"] == "miss"
    assert warm.json()["cache_status"] == "hit"
    assert expired.json()["cache_status"] == "miss"
    assert mock_client.search_all_resources.call_count == 2


def test_explicit_refresh_bypasses_cache_on_security_endpoints() -> None:
    """Explicit refresh=true forces fresh GCP snapshot collection."""
    _reset_state()
    _override_settings(ttl_seconds=300)

    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = [
        iter(_sample_resources()),
        iter(_sample_resources()),
        iter(_sample_resources()),
    ]
    mock_client.search_all_iam_policies.side_effect = [
        iter(_sample_iam_policies()),
        iter(_sample_iam_policies()),
        iter(_sample_iam_policies()),
    ]

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            cold = client.get("/api/v1/security/findings")
            bypassed_paths = client.get("/api/v1/security/attack-paths?refresh=true")
            bypassed_recs = client.get("/api/v1/recommendations?refresh=true")
    finally:
        _reset_state()

    assert cold.json()["cache_status"] == "miss"
    assert bypassed_paths.json()["cache_status"] == "bypassed"
    assert bypassed_recs.json()["cache_status"] == "bypassed"
    assert mock_client.search_all_resources.call_count == 3
    assert mock_client.search_all_iam_policies.call_count == 3


def test_concurrent_security_requests_coalesce_single_flight() -> None:
    """Concurrent requests share one in-flight security snapshot collection instead of duplicating scans."""
    _reset_state()
    _override_settings(ttl_seconds=300)

    def _slow_resources(*args, **kwargs):
        time.sleep(0.08)
        return iter(_sample_resources())

    def _slow_iam(*args, **kwargs):
        time.sleep(0.08)
        return iter(_sample_iam_policies())

    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = _slow_resources
    mock_client.search_all_iam_policies.side_effect = _slow_iam

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            endpoints = [
                "/api/v1/security/findings",
                "/api/v1/security/attack-paths",
                "/api/v1/recommendations",
            ]
            with ThreadPoolExecutor(max_workers=3) as pool:
                responses = list(pool.map(client.get, endpoints))
            inv_response = client.get("/api/v1/inventory")
    finally:
        _reset_state()

    assert all(r.status_code == 200 for r in responses)
    assert inv_response.status_code == 200
    assert mock_client.search_all_resources.call_count == 1
    assert mock_client.search_all_iam_policies.call_count == 1
    statuses = [r.json()["cache_status"] for r in responses]
    assert statuses.count("miss") == 1
    assert statuses.count("hit") == 2
    assert inv_response.json()["cache_status"] == "hit"


def test_auth_refresh_error_invalidates_client_and_is_not_cached() -> None:
    """Credential refresh errors reset cached GCP client, never cache errors, and report 401."""
    _reset_state()
    _override_settings(ttl_seconds=300)

    failing_client = MagicMock()
    failing_client.search_all_resources.side_effect = auth_exceptions.RefreshError(
        "Token expired"
    )
    healthy_client = MagicMock()
    healthy_client.search_all_resources.return_value = iter(_sample_resources())

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ) as mock_adc, patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            side_effect=[failing_client, healthy_client],
        ) as mock_ctor:
            failed = client.get("/api/v1/inventory")
            recovered = client.get("/api/v1/inventory")
    finally:
        _reset_state()

    assert failed.status_code == 401
    assert failed.json()["error"] == "gcp_authentication_error"
    assert recovered.status_code == 200
    assert recovered.json()["cache_status"] == "miss"
    assert mock_adc.call_count == 2
    assert mock_ctor.call_count == 2


def test_permission_denied_not_cached_and_returns_403() -> None:
    """Permission errors return structured 403 and are not cached."""
    _reset_state()
    _override_settings(ttl_seconds=300)

    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = google_exceptions.PermissionDenied(
        "Missing permission"
    )

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            r1 = client.get("/api/v1/inventory")
            r2 = client.get("/api/v1/inventory")
    finally:
        _reset_state()

    assert r1.status_code == 403
    assert r1.json()["error"] == "gcp_permission_denied"
    assert r2.status_code == 403
    assert mock_client.search_all_resources.call_count == 2
