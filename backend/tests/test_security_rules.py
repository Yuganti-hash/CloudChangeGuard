"""Controlled unit and API tests for Phase 3 Security Misconfiguration Detection."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from google.api_core import exceptions as google_exceptions
from google.auth import exceptions as auth_exceptions

from app.core.config import Settings, get_settings
from app.main import app
from app.schemas.security import (
    DetailedAssetResource,
    FindingSeverity,
    FindingStatus,
    IamBindingRecord,
    IamPolicyRecord,
    SecurityCollectionSnapshot,
)
from app.services.security_scan_service import evaluate_security_snapshot

client = TestClient(app)


def _snapshot(
    resources=None,
    iam_policies=None,
    permission_gaps=None,
) -> SecurityCollectionSnapshot:
    return SecurityCollectionSnapshot(
        project_id="test-project",
        mode="real",
        collection_timestamp=datetime.now(timezone.utc),
        resources=resources or [],
        iam_policies=iam_policies or [],
        permission_gaps=permission_gaps or [],
    )


def test_enabled_google_apis_never_trigger_findings() -> None:
    """Enabled serviceusage.googleapis.com/Service entries produce 0 findings."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//serviceusage.googleapis.com/projects/123/services/bigquery.googleapis.com",
                display_name="bigquery.googleapis.com",
                asset_type="serviceusage.googleapis.com/Service",
                location="global",
                state="ENABLED",
            ),
            DetailedAssetResource(
                name="//serviceusage.googleapis.com/projects/123/services/compute.googleapis.com",
                display_name="compute.googleapis.com",
                asset_type="serviceusage.googleapis.com/Service",
                location="global",
                state="ENABLED",
            ),
        ]
    )
    result = evaluate_security_snapshot(snap)
    assert result.resources_scanned == 2
    assert result.confirmed_finding_count == 0
    assert result.insufficient_data_count == 0
    assert result.findings == []


def test_ccg_iam_001_positive_negative_and_permission_gap() -> None:
    """CCG-IAM-001 flags public principals, passes least-privilege, and flags gaps."""
    positive = _snapshot(
        iam_policies=[
            IamPolicyRecord(
                resource="//storage.googleapis.com/public-bucket",
                asset_type="storage.googleapis.com/Bucket",
                bindings=[
                    IamBindingRecord(
                        role="roles/storage.objectViewer",
                        members=["allUsers"],
                    )
                ],
            )
        ]
    )
    pos_res = evaluate_security_snapshot(positive)
    assert pos_res.confirmed_finding_count == 1
    finding = pos_res.findings[0]
    assert finding.rule_id == "CCG-IAM-001"
    assert finding.status == FindingStatus.CONFIRMED
    assert finding.severity == FindingSeverity.CRITICAL
    assert finding.risk_classification == "DIRECT_EXPOSURE"
    assert "allUsers" in finding.evidence["public_members"]

    clean = _snapshot(
        iam_policies=[
            IamPolicyRecord(
                resource="//cloudresourcemanager.googleapis.com/projects/test",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                bindings=[
                    IamBindingRecord(
                        role="roles/viewer",
                        members=["group:sec-team@example.com"],
                    )
                ],
            )
        ]
    )
    assert evaluate_security_snapshot(clean).findings == []

    perm_gap = _snapshot(
        permission_gaps=["Permission denied calling searchAllIamPolicies"]
    )
    gap_res = evaluate_security_snapshot(perm_gap)
    assert gap_res.confirmed_finding_count == 0
    assert gap_res.insufficient_data_count == 2  # CCG-IAM-001 and CCG-IAM-002
    assert all(f.status == FindingStatus.INSUFFICIENT_DATA for f in gap_res.findings)


def test_ccg_iam_002_primitive_roles_use_hygiene_classification() -> None:
    """CCG-IAM-002 flags roles/owner & roles/editor as privilege hygiene risks."""
    snap = _snapshot(
        iam_policies=[
            IamPolicyRecord(
                resource="//cloudresourcemanager.googleapis.com/projects/test-project",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                bindings=[
                    IamBindingRecord(role="roles/owner", members=["user:alice@example.com"]),
                    IamBindingRecord(role="roles/cloudasset.viewer", members=["user:alice@example.com"]),
                ],
            )
        ]
    )
    res = evaluate_security_snapshot(snap)
    assert res.confirmed_finding_count == 1
    f = res.findings[0]
    assert f.rule_id == "CCG-IAM-002"
    assert f.severity == FindingSeverity.MEDIUM
    assert f.risk_classification == "PRIVILEGE_HYGIENE_RISK"
    assert f.evidence["role"] == "roles/owner"


def test_ccg_iam_003_service_account_keys_positive_negative_missing() -> None:
    """CCG-IAM-003 flags USER_MANAGED keys, skips SYSTEM_MANAGED, flags missing keyType."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//iam.googleapis.com/projects/p/serviceAccounts/sa/keys/user1",
                asset_type="iam.googleapis.com/ServiceAccountKey",
                attributes={"keyType": "USER_MANAGED", "keyOrigin": "USER_PROVIDED"},
            ),
            DetailedAssetResource(
                name="//iam.googleapis.com/projects/p/serviceAccounts/sa/keys/sys1",
                asset_type="iam.googleapis.com/ServiceAccountKey",
                attributes={"keyType": "SYSTEM_MANAGED"},
            ),
            DetailedAssetResource(
                name="//iam.googleapis.com/projects/p/serviceAccounts/sa/keys/nodata",
                asset_type="iam.googleapis.com/ServiceAccountKey",
                attributes={},
            ),
        ]
    )
    res = evaluate_security_snapshot(snap)
    assert res.confirmed_finding_count == 1
    assert res.insufficient_data_count == 1
    confirmed = [f for f in res.findings if f.status == FindingStatus.CONFIRMED][0]
    assert confirmed.rule_id == "CCG-IAM-003"
    assert confirmed.risk_classification == "CREDENTIAL_HYGIENE_RISK"
    assert confirmed.evidence["keyType"] == "USER_MANAGED"


def test_ccg_net_001_firewall_positive_negative_and_missing_data() -> None:
    """CCG-NET-001 detects 0.0.0.0/0 SSH/RDP/all, ignores restricted/disabled, handles missing."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/allow-ssh-world",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "direction": "INGRESS",
                    "disabled": False,
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/allow-rdp-disabled",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "direction": "INGRESS",
                    "disabled": True,
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["3389"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/allow-https-corp",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "direction": "INGRESS",
                    "disabled": False,
                    "sourceRanges": ["10.0.0.0/8"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/incomplete",
                asset_type="compute.googleapis.com/Firewall",
                attributes={},
            ),
        ]
    )
    res = evaluate_security_snapshot(snap)
    assert res.confirmed_finding_count == 1
    assert res.insufficient_data_count == 1
    confirmed = [f for f in res.findings if f.status == FindingStatus.CONFIRMED][0]
    assert confirmed.rule_id == "CCG-NET-001"
    assert confirmed.severity == FindingSeverity.CRITICAL
    assert confirmed.evidence["public_source_ranges"] == ["0.0.0.0/0"]


def test_ccg_net_002_default_vpc_positive_and_negative() -> None:
    """CCG-NET-002 detects default VPC as architectural hygiene and ignores custom VPCs."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/networks/default",
                display_name="default",
                asset_type="compute.googleapis.com/Network",
                attributes={"autoCreateSubnetworks": True},
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/networks/prod-vpc",
                display_name="prod-vpc",
                asset_type="compute.googleapis.com/Network",
                attributes={"autoCreateSubnetworks": False},
            ),
        ]
    )
    res = evaluate_security_snapshot(snap)
    assert res.confirmed_finding_count == 1
    f = res.findings[0]
    assert f.rule_id == "CCG-NET-002"
    assert f.severity == FindingSeverity.LOW
    assert f.risk_classification == "ARCHITECTURAL_HYGIENE"


def test_ccg_str_001_and_002_storage_hardening_positive_negative_missing() -> None:
    """CCG-STR-001 and CCG-STR-002 check UBLA and PAP accurately."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//storage.googleapis.com/unhardened-bucket",
                asset_type="storage.googleapis.com/Bucket",
                attributes={
                    "iamConfiguration": {
                        "uniformBucketLevelAccess": {"enabled": False},
                        "publicAccessPrevention": "inherited",
                    }
                },
            ),
            DetailedAssetResource(
                name="//storage.googleapis.com/hardened-bucket",
                asset_type="storage.googleapis.com/Bucket",
                attributes={
                    "iamConfiguration": {
                        "uniformBucketLevelAccess": {"enabled": True},
                        "publicAccessPrevention": "enforced",
                    }
                },
            ),
            DetailedAssetResource(
                name="//storage.googleapis.com/incomplete-bucket",
                asset_type="storage.googleapis.com/Bucket",
                attributes={},
            ),
        ]
    )
    res = evaluate_security_snapshot(snap)
    confirmed_ids = sorted(
        f.rule_id for f in res.findings if f.status == FindingStatus.CONFIRMED
    )
    insufficient_ids = sorted(
        f.rule_id for f in res.findings if f.status == FindingStatus.INSUFFICIENT_DATA
    )
    assert confirmed_ids == ["CCG-STR-001", "CCG-STR-002"]
    assert insufficient_ids == ["CCG-STR-001", "CCG-STR-002"]
    assert all(
        f.risk_classification == "HARDENING_GAP"
        for f in res.findings
        if f.status == FindingStatus.CONFIRMED
    )


def test_ccg_cmp_001_compute_instance_positive_negative_missing() -> None:
    """CCG-CMP-001 flags external IP / broad SA scope, passes private scoped VMs, handles missing."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/web-1",
                asset_type="compute.googleapis.com/Instance",
                attributes={
                    "networkInterfaces": [
                        {
                            "network": "default",
                            "accessConfigs": [{"type": "ONE_TO_ONE_NAT", "natIP": "34.1.2.3"}],
                        }
                    ],
                    "serviceAccounts": [
                        {
                            "email": "123-compute@developer.gserviceaccount.com",
                            "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
                        }
                    ],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/private-app",
                asset_type="compute.googleapis.com/Instance",
                attributes={
                    "networkInterfaces": [{"network": "prod-vpc"}],
                    "serviceAccounts": [
                        {
                            "email": "app-sa@p.iam.gserviceaccount.com",
                            "scopes": ["https://www.googleapis.com/auth/logging.write"],
                        }
                    ],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/no-attrs",
                asset_type="compute.googleapis.com/Instance",
                attributes={},
            ),
        ]
    )
    res = evaluate_security_snapshot(snap)
    assert res.confirmed_finding_count == 1
    assert res.insufficient_data_count == 1
    confirmed = [f for f in res.findings if f.status == FindingStatus.CONFIRMED][0]
    assert confirmed.rule_id == "CCG-CMP-001"
    assert confirmed.severity == FindingSeverity.HIGH
    assert confirmed.risk_classification == "EXPOSURE_AND_PRIVILEGE_RISK"


def test_api_security_findings_endpoint_and_errors() -> None:
    """GET /api/v1/security/findings returns structured response and enforces strict errors."""
    app.dependency_overrides[get_settings] = lambda: Settings(
        gcp_project_id="cloudguardchange-516413",
        gcp_inventory_mode="real",
    )

    mock_resources = [
        SimpleNamespace(
            name="//serviceusage.googleapis.com/projects/123/services/cloudasset.googleapis.com",
            display_name="cloudasset.googleapis.com",
            asset_type="serviceusage.googleapis.com/Service",
            location="global",
            state="ENABLED",
            project="projects/123",
            labels={},
            network_tags=[],
            attributes={},
        )
    ]
    mock_policies = [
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

    mock_client = MagicMock()
    mock_client.search_all_resources.return_value = iter(mock_resources)
    mock_client.search_all_iam_policies.return_value = iter(mock_policies)

    try:
        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            return_value=(MagicMock(), "cloudguardchange-516413"),
        ), patch(
            "app.services.gcp_inventory_service.asset_v1.AssetServiceClient",
            return_value=mock_client,
        ):
            ok_resp = client.get("/api/v1/security/findings")

        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            side_effect=auth_exceptions.DefaultCredentialsError("ADC missing"),
        ):
            adc_err_resp = client.get("/api/v1/security/findings")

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
            perm_err_resp = client.get("/api/v1/security/findings")
    finally:
        app.dependency_overrides.clear()

    assert ok_resp.status_code == 200
    payload = ok_resp.json()
    assert payload["project_id"] == "cloudguardchange-516413"
    assert payload["resources_scanned"] == 1
    assert payload["iam_policies_scanned"] == 1
    assert payload["confirmed_finding_count"] == 1
    assert payload["severity_counts"]["MEDIUM"] == 1
    assert payload["findings"][0]["rule_id"] == "CCG-IAM-002"

    assert adc_err_resp.status_code == 503
    assert adc_err_resp.json()["error"] == "gcp_authentication_error"

    assert perm_err_resp.status_code == 403
    assert perm_err_resp.json()["error"] == "gcp_permission_denied"
