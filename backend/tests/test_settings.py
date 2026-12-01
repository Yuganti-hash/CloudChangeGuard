"""Backend tests for Phase 6B Settings & Security Policy Configuration Centre."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from google.api_core import exceptions as google_exceptions
from google.auth import exceptions as auth_exceptions

from app.core.config import Settings, get_settings
from app.main import app
from app.services.change_analysis_service import clear_analysis_store
from app.services.settings_service import clear_runtime_settings_state

client = TestClient(app)
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "terraform_plans"


def _setup_settings(
    project_id: str = "cloudguardchange-516413",
    mode: str = "real",
) -> None:
    clear_runtime_settings_state()
    clear_analysis_store()
    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode=mode,
    )


def _teardown() -> None:
    app.dependency_overrides.clear()
    clear_runtime_settings_state()
    clear_analysis_store()


def test_get_settings_returns_expected_defaults_and_no_secrets() -> None:
    """GET /api/v1/settings returns all 5 sections cleanly without exposing credentials."""
    _setup_settings()
    try:
        resp = client.get("/api/v1/settings")
    finally:
        _teardown()

    assert resp.status_code == 200
    payload = resp.json()
    assert payload["cloud_provider"]["cloud_provider"] == "Google Cloud Platform"
    assert payload["cloud_provider"]["gcp_project_id"] == "cloudguardchange-516413"
    assert payload["security_policies"]["policy_block_on_new_critical_finding"] is True
    assert payload["security_policies"]["policy_block_on_risk_delta"] == 30
    assert payload["security_policies"]["policy_block_on_confirmed_path_score"] == 80
    assert payload["security_policies"]["policy_warn_on_noncritical_finding"] is True
    assert payload["security_policies"]["policy_warn_on_incomplete_data"] is True
    assert payload["risk_analysis"]["editable"] is False
    assert len(payload["scan_operations"]) == 4

    integrations = {item["integration_id"]: item for item in payload["integrations"]}
    assert integrations["github_actions"]["ready"] is False
    assert "not been verified" in integrations["github_actions"]["detail"].lower()

    raw_text = json.dumps(payload).lower()
    assert "private_key" not in raw_text
    assert "refresh_token" not in raw_text
    assert "access_token" not in raw_text


def test_update_security_policies_validation_and_reset() -> None:
    """Rejects invalid bounds and supports boolean/numeric updates plus default reset."""
    _setup_settings()
    try:
        # Invalid: negative risk delta
        bad_delta = client.put(
            "/api/v1/settings/security-policies",
            json={
                "policy_block_on_new_critical_finding": True,
                "policy_block_on_risk_delta": 0,
                "policy_block_on_confirmed_path_score": 80,
                "policy_warn_on_noncritical_finding": True,
                "policy_warn_on_incomplete_data": True,
                "policy_warn_min_path_score": 40,
            },
        )
        assert bad_delta.status_code == 422

        # Invalid: warn_min_path_score > block_on_confirmed_path_score
        bad_order = client.put(
            "/api/v1/settings/security-policies",
            json={
                "policy_block_on_new_critical_finding": True,
                "policy_block_on_risk_delta": 30,
                "policy_block_on_confirmed_path_score": 50,
                "policy_warn_on_noncritical_finding": True,
                "policy_warn_on_incomplete_data": True,
                "policy_warn_min_path_score": 70,
            },
        )
        assert bad_order.status_code == 422

        # Valid update: booleans + numeric thresholds
        update_resp = client.put(
            "/api/v1/settings/security-policies",
            json={
                "policy_block_on_new_critical_finding": False,
                "policy_block_on_risk_delta": 75,
                "policy_block_on_confirmed_path_score": 90,
                "policy_warn_on_noncritical_finding": False,
                "policy_warn_on_incomplete_data": False,
                "policy_warn_min_path_score": 45,
            },
        )
        assert update_resp.status_code == 200
        upd = update_resp.json()
        assert upd["is_modified_from_defaults"] is True
        assert upd["security_policies"]["policy_block_on_new_critical_finding"] is False
        assert upd["security_policies"]["policy_block_on_risk_delta"] == 75
        assert upd["security_policies"]["policy_block_on_confirmed_path_score"] == 90
        assert upd["security_policies"]["policy_warn_on_noncritical_finding"] is False
        assert upd["security_policies"]["policy_warn_on_incomplete_data"] is False

        # Reset back to defaults
        reset_resp = client.post("/api/v1/settings/security-policies/reset")
        assert reset_resp.status_code == 200
        rst = reset_resp.json()
        assert rst["is_modified_from_defaults"] is False
        assert rst["security_policies"]["policy_block_on_risk_delta"] == 30
        assert rst["security_policies"]["policy_block_on_new_critical_finding"] is True
    finally:
        _teardown()


def test_updated_policies_affect_subsequent_change_analysis() -> None:
    """Saving runtime policy thresholds changes POST /api/v1/changes/analyze outcomes."""
    _setup_settings()
    plan = json.loads((FIXTURE_DIR / "privilege_escalation.json").read_text(encoding="utf-8"))
    unknown_plan = json.loads((FIXTURE_DIR / "unknown_and_sensitive.json").read_text(encoding="utf-8"))

    try:
        # 1. Default risk_delta=30 -> privilege_escalation (+42) is BLOCK
        r1 = client.post(
            "/api/v1/changes/analyze",
            json={"plan": plan, "baseline_mode": "plan_only"},
        )
        assert r1.status_code == 200
        assert r1.json()["policy_decision"]["decision"] == "BLOCK"

        # 2. Raise block risk delta to 60 -> privilege_escalation becomes WARN
        client.put(
            "/api/v1/settings/security-policies",
            json={
                "policy_block_on_new_critical_finding": True,
                "policy_block_on_risk_delta": 60,
                "policy_block_on_confirmed_path_score": 80,
                "policy_warn_on_noncritical_finding": True,
                "policy_warn_on_incomplete_data": True,
                "policy_warn_min_path_score": 40,
            },
        )
        r2 = client.post(
            "/api/v1/changes/analyze",
            json={"plan": plan, "baseline_mode": "plan_only"},
        )
        assert r2.status_code == 200
        assert r2.json()["policy_decision"]["decision"] == "WARN"

        # 3. Disable warn_on_noncritical_finding & warn_on_incomplete_data -> unknown_and_sensitive becomes ALLOW
        client.put(
            "/api/v1/settings/security-policies",
            json={
                "policy_block_on_new_critical_finding": True,
                "policy_block_on_risk_delta": 60,
                "policy_block_on_confirmed_path_score": 80,
                "policy_warn_on_noncritical_finding": False,
                "policy_warn_on_incomplete_data": False,
                "policy_warn_min_path_score": 40,
            },
        )
        r3 = client.post(
            "/api/v1/changes/analyze",
            json={"plan": unknown_plan, "baseline_mode": "plan_only"},
        )
        assert r3.status_code == 200
        assert r3.json()["policy_decision"]["decision"] == "ALLOW"
    finally:
        _teardown()


def test_connection_test_success_disconnected_and_permission_error() -> None:
    """POST /api/v1/settings/test-connection distinguishes connected, permission_error, and disconnected."""
    _setup_settings()

    mock_client = MagicMock()
    mock_client.search_all_resources.return_value = iter(
        [
            SimpleNamespace(
                name="//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413",
                display_name="CloudGuardChange",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                location="global",
                state="ACTIVE",
                project="projects/123",
            )
        ]
    )

    try:
        # 1. Connected
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            ok_resp = client.post("/api/v1/settings/test-connection")
        assert ok_resp.status_code == 200
        assert ok_resp.json()["connection_status"] == "connected"
        assert ok_resp.json()["resource_count_observed"] == 1

        # 2. Permission error
        mock_client.search_all_resources.side_effect = google_exceptions.PermissionDenied(
            "Missing roles/cloudasset.viewer"
        )
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            perm_resp = client.post("/api/v1/settings/test-connection")
        assert perm_resp.status_code == 200
        assert perm_resp.json()["connection_status"] == "permission_error"
        assert perm_resp.json()["error_code"] == "gcp_permission_denied"

        # 3. ADC missing -> disconnected
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            side_effect=auth_exceptions.DefaultCredentialsError("ADC not found"),
        ):
            disc_resp = client.post("/api/v1/settings/test-connection")
        assert disc_resp.status_code == 200
        assert disc_resp.json()["connection_status"] == "disconnected"
        assert disc_resp.json()["error_code"] == "gcp_authentication_error"
    finally:
        _teardown()
