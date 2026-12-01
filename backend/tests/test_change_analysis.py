"""Controlled tests for Phase 5 Predictive Change Analysis, Policy Gate, and CLI."""

import json
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from google.auth import exceptions as auth_exceptions

from app.cli.evaluate_plan import run_cli
from app.core.config import Settings, get_settings
from app.main import app
from app.schemas.attack_path import PathClassification
from app.schemas.change_analysis import (
    BaselineMode,
    ChangeAction,
    PolicyDecisionLevel,
)
from app.services.change_analysis_service import (
    analyze_terraform_plan,
    clear_analysis_store,
)
from app.services.terraform_plan_parser import REDACTED_SENTINEL

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "terraform_plans"
client = TestClient(app)


def _load_fixture(filename: str) -> dict:
    return json.loads((FIXTURE_DIR / filename).read_text(encoding="utf-8"))


def _settings(**overrides) -> Settings:
    return Settings(
        gcp_project_id="test-project",
        gcp_inventory_mode="real",
        **overrides,
    )


def test_safe_hardening_plan_reduces_risk_and_allows() -> None:
    """Hardening a bucket and deleting a public SSH firewall resolves risks -> ALLOW."""
    plan = _load_fixture("safe_hardening.json")
    result = analyze_terraform_plan(
        plan=plan,
        settings=_settings(),
        baseline_mode=BaselineMode.PLAN_ONLY,
        store_result=False,
    )

    assert result.baseline_source_label == "terraform_prior_state"
    assert result.policy_decision.decision == PolicyDecisionLevel.ALLOW
    assert result.policy_decision.should_block is False
    assert result.risk_comparison.risk_delta < 0
    assert len(result.finding_diff.resolved) >= 3
    assert [c.action for c in result.resource_changes] == [
        ChangeAction.MODIFIED,
        ChangeAction.DELETED,
    ]


def test_dangerous_ssh_firewall_creates_confirmed_path_and_blocks() -> None:
    """Creating 0.0.0.0/0 SSH firewall targeting VM with roles/editor -> BLOCK."""
    plan = _load_fixture("dangerous_ssh_vm.json")
    result = analyze_terraform_plan(
        plan=plan,
        settings=_settings(),
        baseline_mode=BaselineMode.PLAN_ONLY,
        store_result=False,
    )

    assert result.policy_decision.decision == PolicyDecisionLevel.BLOCK
    assert result.policy_decision.should_block is True
    assert result.risk_comparison.risk_delta > 0
    assert any(f.rule_id == "CCG-NET-001" for f in result.finding_diff.introduced)
    assert any(
        p.classification == PathClassification.CONFIRMED and p.risk_score >= 80
        for p in result.attack_path_diff.new_paths
    )
    policy_ids = {p.policy_id for p in result.policy_decision.triggered_policies}
    assert "CCG-POL-BLOCK-001" in policy_ids
    assert "CCG-POL-BLOCK-002" in policy_ids


def test_public_iam_allusers_blocks() -> None:
    """Granting allUsers on a storage bucket -> BLOCK with CCG-IAM-001."""
    plan = _load_fixture("public_iam_bucket.json")
    result = analyze_terraform_plan(
        plan=plan,
        settings=_settings(),
        baseline_mode=BaselineMode.PLAN_ONLY,
        store_result=False,
    )

    assert result.policy_decision.decision == PolicyDecisionLevel.BLOCK
    assert any(f.rule_id == "CCG-IAM-001" for f in result.finding_diff.introduced)
    assert any(
        p.classification == PathClassification.CONFIRMED
        for p in result.attack_path_diff.new_paths
    )


def test_privilege_escalation_warns_and_is_configurable() -> None:
    """Adding roles/owner creates a POTENTIAL path -> WARN, or BLOCK with lower delta threshold."""
    plan = _load_fixture("privilege_escalation.json")

    warn_res = analyze_terraform_plan(
        plan=plan,
        settings=_settings(policy_block_on_risk_delta=60),
        baseline_mode=BaselineMode.PLAN_ONLY,
        store_result=False,
    )
    assert warn_res.policy_decision.decision == PolicyDecisionLevel.WARN
    assert warn_res.policy_decision.should_block is False
    assert any(
        p.classification == PathClassification.POTENTIAL
        for p in warn_res.attack_path_diff.new_paths
    )

    block_res = analyze_terraform_plan(
        plan=plan,
        settings=_settings(policy_block_on_risk_delta=20),
        baseline_mode=BaselineMode.PLAN_ONLY,
        store_result=False,
    )
    assert block_res.policy_decision.decision == PolicyDecisionLevel.BLOCK
    assert block_res.policy_decision.should_block is True


def test_sensitive_redaction_and_after_unknown_incomplete_warning() -> None:
    """Sensitive fields are redacted everywhere; unknown security fields trigger WARN."""
    plan = _load_fixture("unknown_and_sensitive.json")
    result = analyze_terraform_plan(
        plan=plan,
        settings=_settings(),
        baseline_mode=BaselineMode.PLAN_ONLY,
        store_result=False,
    )

    serialized = result.model_dump_json()
    assert "SUPER-SECRET-PRIVATE-KEY-DO-NOT-LEAK" not in serialized
    assert REDACTED_SENTINEL in serialized

    key_change = [c for c in result.resource_changes if c.name == "deploy_key"][0]
    assert "after.private_key" in key_change.sensitive_fields
    assert key_change.after["private_key"] == REDACTED_SENTINEL

    fw_change = [c for c in result.resource_changes if c.name == "dynamic_fw"][0]
    assert "source_ranges" in fw_change.unknown_fields
    assert result.policy_decision.decision == PolicyDecisionLevel.WARN
    assert any(
        p.policy_id == "CCG-POL-WARN-003"
        for p in result.policy_decision.triggered_policies
    )


def test_replaced_action_supported() -> None:
    """Terraform ['delete', 'create'] maps cleanly to REPLACED."""
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.9.5",
        "resource_changes": [
            {
                "address": "google_compute_network.vpc",
                "type": "google_compute_network",
                "name": "vpc",
                "change": {
                    "actions": ["delete", "create"],
                    "before": {
                        "project": "test-project",
                        "name": "default",
                        "auto_create_subnetworks": True,
                    },
                    "after": {
                        "project": "test-project",
                        "name": "custom-vpc",
                        "auto_create_subnetworks": False,
                    },
                    "after_unknown": {},
                    "before_sensitive": {},
                    "after_sensitive": {},
                },
            }
        ],
    }
    result = analyze_terraform_plan(
        plan=plan,
        settings=_settings(),
        baseline_mode=BaselineMode.PLAN_ONLY,
        store_result=False,
    )
    assert result.resource_changes[0].action == ChangeAction.REPLACED
    assert result.policy_decision.decision == PolicyDecisionLevel.ALLOW
    assert any(f.rule_id == "CCG-NET-002" for f in result.finding_diff.resolved)


def test_changes_api_endpoints_store_validation_and_gcp_error_handling() -> None:
    """Test POST /analyze, GET /latest, GET /{id}, size limit, and strict GCP ADC error."""
    clear_analysis_store()
    app.dependency_overrides[get_settings] = lambda: _settings(
        max_terraform_plan_bytes=1024 * 1024
    )

    try:
        # 1. Empty store returns 404 on /latest
        assert client.get("/api/v1/changes/latest").status_code == 404

        # 2. Analyze plan_only -> stores and returns 200
        plan = _load_fixture("dangerous_ssh_vm.json")
        post_resp = client.post(
            "/api/v1/changes/analyze",
            json={"plan": plan, "baseline_mode": "plan_only"},
        )
        assert post_resp.status_code == 200
        created = post_resp.json()
        assert created["policy_decision"]["decision"] == "BLOCK"

        # 3. /latest and /{id} retrieve stored analysis
        latest_resp = client.get("/api/v1/changes/latest")
        assert latest_resp.status_code == 200
        assert latest_resp.json()["analysis_id"] == created["analysis_id"]

        by_id_resp = client.get(f"/api/v1/changes/{created['analysis_id']}")
        assert by_id_resp.status_code == 200
        assert by_id_resp.json()["analysis_id"] == created["analysis_id"]

        # 4. Invalid plan payload -> 400
        bad_resp = client.post(
            "/api/v1/changes/analyze",
            json={"plan": {"hello": "world"}, "baseline_mode": "plan_only"},
        )
        assert bad_resp.status_code == 400
        assert bad_resp.json()["error"] == "invalid_terraform_plan"

        # 5. Live GCP baseline mode with missing ADC fails strictly (503, no mock fallback)
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            side_effect=auth_exceptions.DefaultCredentialsError("ADC missing"),
        ):
            gcp_err = client.post(
                "/api/v1/changes/analyze",
                json={"plan": plan, "baseline_mode": "gcp"},
            )
        assert gcp_err.status_code == 503
        assert gcp_err.json()["error"] == "gcp_authentication_error"

        # 6. Oversized payload rejected with 413
        app.dependency_overrides[get_settings] = lambda: _settings(
            max_terraform_plan_bytes=50
        )
        oversized = client.post(
            "/api/v1/changes/analyze",
            json={"plan": plan, "baseline_mode": "plan_only"},
        )
        assert oversized.status_code == 413
        assert oversized.json()["error"] == "terraform_plan_too_large"
    finally:
        app.dependency_overrides.clear()
        clear_analysis_store()


def test_cli_evaluator_exit_codes_and_summary(tmp_path: Path) -> None:
    """CLI exits 1 on BLOCK and 0 on ALLOW, writing redacted summary markdown."""
    allow_summary = tmp_path / "allow.md"
    allow_code = run_cli(
        plan_path=FIXTURE_DIR / "safe_hardening.json",
        baseline_mode="plan_only",
        summary_out=allow_summary,
    )
    assert allow_code == 0
    assert "ALLOW" in allow_summary.read_text(encoding="utf-8")

    block_summary = tmp_path / "block.md"
    block_code = run_cli(
        plan_path=FIXTURE_DIR / "dangerous_ssh_vm.json",
        baseline_mode="plan_only",
        summary_out=block_summary,
    )
    assert block_code == 1
    assert "BLOCK" in block_summary.read_text(encoding="utf-8")
