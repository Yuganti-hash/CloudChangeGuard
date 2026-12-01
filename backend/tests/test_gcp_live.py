r"""Manual real-GCP connectivity test (skipped in normal pytest runs).

Run manually with:
    $env:RUN_GCP_LIVE_TESTS="1"
    .\.venv\Scripts\python.exe -m pytest tests/test_gcp_live.py -v
"""

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.main import app


@pytest.mark.skipif(
    os.getenv("RUN_GCP_LIVE_TESTS") != "1",
    reason="Manual live GCP connectivity test; set RUN_GCP_LIVE_TESTS=1 to run.",
)
def test_live_gcp_inventory_via_adc() -> None:
    """Verify read-only Cloud Asset Inventory collection against real GCP via ADC."""
    project_id = os.getenv("GCP_PROJECT_ID", "cloudguardchange-516413")
    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode="real",
    )
    client = TestClient(app)

    try:
        response = client.get("/api/v1/inventory")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["project_id"] == project_id
    assert payload["mode"] == "real"
    assert payload["total_resource_count"] == len(payload["resources"])
    assert isinstance(payload["resource_types"], list)
    assert isinstance(payload["locations"], list)


@pytest.mark.skipif(
    os.getenv("RUN_GCP_LIVE_TESTS") != "1",
    reason="Manual live GCP connectivity test; set RUN_GCP_LIVE_TESTS=1 to run.",
)
def test_live_gcp_security_findings_via_adc() -> None:
    """Verify read-only Phase 3 security scan against real GCP via ADC."""
    project_id = os.getenv("GCP_PROJECT_ID", "cloudguardchange-516413")
    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode="real",
    )
    client = TestClient(app)

    try:
        response = client.get("/api/v1/security/findings")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["project_id"] == project_id
    assert payload["mode"] == "real"
    assert payload["resources_scanned"] >= 1
    assert isinstance(payload["findings"], list)


@pytest.mark.skipif(
    os.getenv("RUN_GCP_LIVE_TESTS") != "1",
    reason="Manual live GCP connectivity test; set RUN_GCP_LIVE_TESTS=1 to run.",
)
def test_live_gcp_attack_paths_via_adc() -> None:
    """Verify read-only Phase 4 attack-path analysis against real GCP via ADC."""
    project_id = os.getenv("GCP_PROJECT_ID", "cloudguardchange-516413")
    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode="real",
    )
    client = TestClient(app)

    try:
        response = client.get("/api/v1/security/attack-paths")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["project_id"] == project_id
    assert payload["mode"] == "real"
    assert payload["resources_analyzed"] >= 1
    assert isinstance(payload["attack_paths"], list)
    assert isinstance(payload["graph"]["nodes"], list)


@pytest.mark.skipif(
    os.getenv("RUN_GCP_LIVE_TESTS") != "1",
    reason="Manual live GCP connectivity test; set RUN_GCP_LIVE_TESTS=1 to run.",
)
def test_live_gcp_change_analysis_baseline_via_adc() -> None:
    """Verify Phase 5 change analysis evaluates a plan against live GCP ADC baseline read-only."""
    project_id = os.getenv("GCP_PROJECT_ID", "cloudguardchange-516413")
    plan_path = (
        Path(__file__).parent / "fixtures" / "terraform_plans" / "public_iam_bucket.json"
    )
    plan_dict = json.loads(plan_path.read_text(encoding="utf-8"))

    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id=project_id,
        gcp_inventory_mode="real",
    )
    client = TestClient(app)

    try:
        response = client.post(
            "/api/v1/changes/analyze",
            json={"plan": plan_dict, "baseline_mode": "gcp"},
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["project_id"] == project_id
    assert payload["baseline_source_label"] == "live_gcp_cloud_asset_inventory"
    assert payload["policy_decision"]["decision"] == "BLOCK"
    assert payload["before_path_counts"]["POTENTIAL"] >= 1
