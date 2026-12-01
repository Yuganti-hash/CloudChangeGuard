"""Unit and error-handling tests for GCP inventory endpoint using mocked GCP responses."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from google.api_core import exceptions as google_exceptions
from google.auth import exceptions as auth_exceptions

from app.core.config import Settings, get_settings
from app.main import app

client = TestClient(app)


def _override_settings(
    project_id: str = "cloudguardchange-516413",
    mode: str = "real",
) -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode=mode,
    )


def _clear_overrides() -> None:
    app.dependency_overrides.clear()


def test_inventory_real_mode_mocked_success() -> None:
    """GET /api/v1/inventory normalizes mocked Cloud Asset Inventory resources."""
    _override_settings(project_id="cloudguardchange-516413", mode="real")

    mock_resources = [
        SimpleNamespace(
            name="//storage.googleapis.com/example-bucket",
            display_name="example-bucket",
            asset_type="storage.googleapis.com/Bucket",
            location="us-central1",
            state="",
            project="projects/123456",
        ),
        SimpleNamespace(
            name="//serviceusage.googleapis.com/projects/123456/services/cloudasset.googleapis.com",
            display_name="cloudasset.googleapis.com",
            asset_type="serviceusage.googleapis.com/Service",
            location="global",
            state="ENABLED",
            project="projects/123456",
        ),
    ]

    mock_client = MagicMock()
    mock_client.search_all_resources.return_value = iter(mock_resources)

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            response = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()

    assert response.status_code == 200
    payload = response.json()
    assert payload["project_id"] == "cloudguardchange-516413"
    assert payload["mode"] == "real"
    assert payload["collection_timestamp"]
    assert payload["total_resource_count"] == 2
    assert payload["resource_types"] == [
        "serviceusage.googleapis.com/Service",
        "storage.googleapis.com/Bucket",
    ]
    assert payload["locations"] == ["global", "us-central1"]
    assert len(payload["resource_names"]) == 2
    assert payload["resources"][0]["state"] is None
    assert payload["resources"][1]["state"] == "ENABLED"
    mock_client.search_all_resources.assert_called_once_with(
        request={"scope": "projects/cloudguardchange-516413"}
    )


def test_inventory_real_mode_empty_results() -> None:
    """Empty GCP asset responses return count 0 and empty lists gracefully."""
    _override_settings(project_id="cloudguardchange-516413", mode="real")

    mock_client = MagicMock()
    mock_client.search_all_resources.return_value = iter([])

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            response = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()

    assert response.status_code == 200
    payload = response.json()
    assert payload["total_resource_count"] == 0
    assert payload["resource_types"] == []
    assert payload["resource_names"] == []
    assert payload["locations"] == []
    assert payload["resources"] == []


def test_inventory_mock_mode_returns_sample_resources() -> None:
    """Explicit mock mode returns sample resources and supports asset_types filtering."""
    _override_settings(project_id="cloudguardchange-516413", mode="mock")
    try:
        response = client.get("/api/v1/inventory")
        filtered = client.get(
            "/api/v1/inventory",
            params={"asset_types": ["storage.googleapis.com/Bucket"]},
        )
    finally:
        _clear_overrides()

    assert response.status_code == 200
    payload = response.json()
    assert payload["mode"] == "mock"
    assert payload["total_resource_count"] == 3

    assert filtered.status_code == 200
    filtered_payload = filtered.json()
    assert filtered_payload["total_resource_count"] == 1
    assert filtered_payload["resource_types"] == ["storage.googleapis.com/Bucket"]


def test_inventory_adc_missing_does_not_fallback_to_mock() -> None:
    """Missing ADC credentials must fail explicitly with 503 and never return mock data."""
    _override_settings(project_id="cloudguardchange-516413", mode="real")
    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            side_effect=auth_exceptions.DefaultCredentialsError("ADC not found"),
        ):
            response = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()

    assert response.status_code == 503
    payload = response.json()
    assert payload["error"] == "gcp_authentication_error"
    assert "resources" not in payload


def test_inventory_permission_denied_returns_403() -> None:
    """Cloud Asset Inventory PermissionDenied maps cleanly to HTTP 403."""
    _override_settings(project_id="cloudguardchange-516413", mode="real")
    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = google_exceptions.PermissionDenied(
        "Caller lacks cloudasset.assets.searchAllResources"
    )
    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            response = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()

    assert response.status_code == 403
    assert response.json()["error"] == "gcp_permission_denied"


def test_inventory_project_not_found_returns_404() -> None:
    """Cloud Asset Inventory NotFound maps cleanly to HTTP 404."""
    _override_settings(project_id="missing-project", mode="real")
    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = google_exceptions.NotFound(
        "Project not found"
    )
    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "missing-project"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            response = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()

    assert response.status_code == 404
    assert response.json()["error"] == "gcp_project_not_found"


def test_inventory_api_error_returns_502() -> None:
    """Unexpected GoogleAPICallError maps cleanly to HTTP 502."""
    _override_settings(project_id="cloudguardchange-516413", mode="real")
    mock_client = MagicMock()
    mock_client.search_all_resources.side_effect = google_exceptions.ServiceUnavailable(
        "Upstream timeout"
    )
    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            response = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()

    assert response.status_code == 502
    assert response.json()["error"] == "gcp_api_error"


def test_inventory_missing_project_id_and_invalid_mode() -> None:
    """Configuration validation rejects missing project ID in real mode and invalid modes."""
    _override_settings(project_id="", mode="real")
    try:
        missing_proj_resp = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()
    assert missing_proj_resp.status_code == 400
    assert missing_proj_resp.json()["error"] == "missing_gcp_project_id"

    _override_settings(project_id="cloudguardchange-516413", mode="invalid")
    try:
        bad_mode_resp = client.get("/api/v1/inventory")
    finally:
        _clear_overrides()
    assert bad_mode_resp.status_code == 400
    assert bad_mode_resp.json()["error"] == "invalid_inventory_mode"
