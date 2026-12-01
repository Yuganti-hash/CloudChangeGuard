"""Controlled unit and API tests for Phase 6A Security Remediation Centre."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from google.api_core import exceptions as google_exceptions
from google.auth import exceptions as auth_exceptions

from app.core.config import Settings, get_settings
from app.main import app
from app.schemas.recommendations import RemediationStatus
from app.schemas.security import (
    FindingSeverity,
    FindingStatus,
    SecurityFinding,
    SecurityScanResponse,
    SeverityCounts,
)
from app.services.remediation_service import (
    REMEDIATION_CATALOG,
    build_recommendation_for_finding,
    clear_remediation_history,
    generate_recommendations_from_scan,
)

client = TestClient(app)


def _make_finding(
    rule_id: str,
    severity: FindingSeverity = FindingSeverity.HIGH,
    status: FindingStatus = FindingStatus.CONFIRMED,
    asset_type: str = "compute.googleapis.com/Firewall",
    affected_resource: str = "//compute.googleapis.com/projects/p/global/firewalls/fw-1",
    evidence=None,
) -> SecurityFinding:
    return SecurityFinding(
        rule_id=rule_id,
        title=f"Finding {rule_id}",
        category="NETWORK" if "NET" in rule_id else "IAM",
        severity=severity,
        status=status,
        risk_classification="DIRECT_EXPOSURE",
        affected_resource=affected_resource,
        asset_type=asset_type,
        evidence=evidence if evidence is not None else {},
        explanation="Observed test finding explanation.",
        remediation="Observed test finding remediation.",
    )


def test_all_supported_finding_ids_map_with_safe_terraform_snippets() -> None:
    """Every supported rule ID maps to specific guidance and placeholder Terraform HCL."""
    expected_rules = [
        ("CCG-IAM-001", "storage.googleapis.com/Bucket", FindingSeverity.CRITICAL),
        ("CCG-IAM-002", "cloudresourcemanager.googleapis.com/Project", FindingSeverity.MEDIUM),
        ("CCG-IAM-003", "iam.googleapis.com/ServiceAccountKey", FindingSeverity.MEDIUM),
        ("CCG-NET-001", "compute.googleapis.com/Firewall", FindingSeverity.CRITICAL),
        ("CCG-NET-002", "compute.googleapis.com/Network", FindingSeverity.LOW),
        ("CCG-STR-001", "storage.googleapis.com/Bucket", FindingSeverity.MEDIUM),
        ("CCG-STR-002", "storage.googleapis.com/Bucket", FindingSeverity.MEDIUM),
        ("CCG-CMP-001", "compute.googleapis.com/Instance", FindingSeverity.HIGH),
    ]
    assert set(REMEDIATION_CATALOG.keys()) == {r[0] for r in expected_rules}

    for rule_id, asset_type, severity in expected_rules:
        finding = _make_finding(
            rule_id=rule_id,
            severity=severity,
            asset_type=asset_type,
        )
        rec = build_recommendation_for_finding(finding)
        assert rec.finding_id == rule_id
        assert rec.remediation_status == RemediationStatus.OPEN
        assert rec.why_it_matters
        assert rec.recommended_remediation
        assert rec.expected_improvement
        assert len(rec.verification_instructions) >= 1
        assert rec.terraform_example is not None
        assert "<" in rec.terraform_example.hcl and ">" in rec.terraform_example.hcl
        assert "cloudguardchange-516413" not in rec.terraform_example.hcl
        assert "review" in rec.terraform_example.review_notice.lower()


def test_unknown_finding_id_falls_back_safely_without_fabricated_hcl() -> None:
    """Unknown finding IDs produce safe generic guidance without inventing Terraform HCL."""
    finding = _make_finding(
        rule_id="CCG-UNKNOWN-999",
        severity=FindingSeverity.LOW,
        evidence={"observed": "custom_flag"},
    )
    rec = build_recommendation_for_finding(finding)
    assert rec.finding_id == "CCG-UNKNOWN-999"
    assert rec.remediation_status == RemediationStatus.OPEN
    assert rec.terraform_example is None
    assert rec.evidence == {"observed": "custom_flag"}


def test_insufficient_data_and_missing_evidence_handling() -> None:
    """Insufficient-data findings list missing telemetry and omit Terraform snippets."""
    finding_with_fields = _make_finding(
        rule_id="CCG-NET-001",
        severity=FindingSeverity.INFO,
        status=FindingStatus.INSUFFICIENT_DATA,
        evidence={"missing_fields": ["sourceRanges", "allowed"]},
    )
    rec1 = build_recommendation_for_finding(finding_with_fields)
    assert rec1.finding_status == FindingStatus.INSUFFICIENT_DATA
    assert rec1.terraform_example is None
    assert rec1.missing_information == ["sourceRanges", "allowed"]

    finding_empty_evidence = _make_finding(
        rule_id="CCG-STR-001",
        severity=FindingSeverity.INFO,
        status=FindingStatus.INSUFFICIENT_DATA,
        evidence={},
    )
    rec2 = build_recommendation_for_finding(finding_empty_evidence)
    assert rec2.terraform_example is None
    assert len(rec2.missing_information) == 1


def test_no_fabricated_recommendations_and_scan_verified_resolution() -> None:
    """Empty scans return 0 recommendations; subsequent clean scans mark resolved honestly."""
    clear_remediation_history()
    now = datetime.now(timezone.utc)

    empty_scan = SecurityScanResponse(
        project_id="clean-proj",
        mode="real",
        scan_timestamp=now,
        resources_scanned=5,
        iam_policies_scanned=1,
        confirmed_finding_count=0,
        insufficient_data_count=0,
        severity_counts=SeverityCounts(),
        permission_gaps=[],
        findings=[],
    )
    empty_res = generate_recommendations_from_scan(empty_scan)
    assert empty_res.summary.total_recommendations == 0
    assert empty_res.recommendations == []

    # First scan observes a CRITICAL finding -> OPEN
    f1 = _make_finding(
        rule_id="CCG-NET-001",
        severity=FindingSeverity.CRITICAL,
        affected_resource="//compute.googleapis.com/projects/p/global/firewalls/open-ssh",
    )
    scan_with_finding = SecurityScanResponse(
        project_id="proj-a",
        mode="real",
        scan_timestamp=now,
        resources_scanned=2,
        iam_policies_scanned=0,
        confirmed_finding_count=1,
        insufficient_data_count=0,
        severity_counts=SeverityCounts(CRITICAL=1),
        permission_gaps=[],
        findings=[f1],
    )
    res1 = generate_recommendations_from_scan(scan_with_finding)
    assert res1.summary.open_count == 1
    assert res1.summary.resolved_count == 0
    assert res1.recommendations[0].remediation_status == RemediationStatus.OPEN

    # Subsequent scan confirms finding disappeared -> RESOLVED
    scan_after_fix = SecurityScanResponse(
        project_id="proj-a",
        mode="real",
        scan_timestamp=now,
        resources_scanned=2,
        iam_policies_scanned=0,
        confirmed_finding_count=0,
        insufficient_data_count=0,
        severity_counts=SeverityCounts(),
        permission_gaps=[],
        findings=[],
    )
    res2 = generate_recommendations_from_scan(scan_after_fix)
    assert res2.summary.open_count == 0
    assert res2.summary.resolved_count == 1
    assert res2.summary.critical_count == 0
    assert res2.recommendations[0].remediation_status == RemediationStatus.RESOLVED
    clear_remediation_history()


def test_api_recommendations_endpoint_and_errors() -> None:
    """GET /api/v1/recommendations returns scan-derived guidance and enforces strict errors."""
    clear_remediation_history()
    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id="cloudguardchange-516413",
        gcp_inventory_mode="real",
    )

    mock_client = MagicMock()
    mock_client.search_all_resources.return_value = iter([])
    mock_client.search_all_iam_policies.return_value = iter(
        [
            SimpleNamespace(
                resource="//cloudresourcemanager.googleapis.com/projects/cloudguardchange-516413",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                project="projects/123",
                policy=SimpleNamespace(
                    bindings=[
                        SimpleNamespace(
                            role="roles/owner",
                            members=["user:yuguhatwar@gmail.com"],
                        )
                    ]
                ),
            )
        ]
    )

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            ok_resp = client.get("/api/v1/recommendations")

        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            side_effect=auth_exceptions.DefaultCredentialsError("ADC missing"),
        ):
            adc_err = client.get("/api/v1/recommendations")

        mock_client.search_all_resources.side_effect = google_exceptions.PermissionDenied(
            "Denied"
        )
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            perm_err = client.get("/api/v1/recommendations")
    finally:
        app.dependency_overrides.clear()
        clear_remediation_history()

    assert ok_resp.status_code == 200
    payload = ok_resp.json()
    assert payload["project_id"] == "cloudguardchange-516413"
    assert payload["summary"]["total_recommendations"] == 1
    assert payload["summary"]["medium_count"] == 1
    rec = payload["recommendations"][0]
    assert rec["finding_id"] == "CCG-IAM-002"
    assert rec["remediation_status"] == "OPEN"
    assert rec["terraform_example"]["resource_type"] == "google_project_iam_member"

    assert adc_err.status_code == 503
    assert adc_err.json()["error"] == "gcp_authentication_error"

    assert perm_err.status_code == 403
    assert perm_err.json()["error"] == "gcp_permission_denied"
