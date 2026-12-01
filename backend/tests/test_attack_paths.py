"""Controlled unit and API tests for Phase 4 NetworkX Attack-Path Analysis."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from google.api_core import exceptions as google_exceptions
from google.auth import exceptions as auth_exceptions

from app.core.config import Settings, get_settings
from app.main import app
from app.schemas.attack_path import PathClassification
from app.schemas.security import (
    DetailedAssetResource,
    IamBindingRecord,
    IamPolicyRecord,
    SecurityCollectionSnapshot,
)
from app.services.attack_path_service import analyze_attack_paths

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


def test_confirmed_public_ingress_vm_to_sa_to_iam_path() -> None:
    """Scenario A: Verified public firewall + matching VM + broad SA + editor role -> CONFIRMED."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/allow-ssh",
                display_name="allow-ssh",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "priority": 1000,
                    "direction": "INGRESS",
                    "disabled": False,
                    "network": "https://www.googleapis.com/compute/v1/projects/p/global/networks/default",
                    "sourceRanges": ["0.0.0.0/0"],
                    "targetTags": ["web-ssh"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/bastion-1",
                display_name="bastion-1",
                asset_type="compute.googleapis.com/Instance",
                network_tags=["web-ssh"],
                attributes={
                    "networkInterfaces": [
                        {
                            "network": "projects/p/global/networks/default",
                            "accessConfigs": [{"type": "ONE_TO_ONE_NAT", "natIP": "34.10.20.30"}],
                        }
                    ],
                    "serviceAccounts": [
                        {
                            "email": "app-vm@p.iam.gserviceaccount.com",
                            "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
                        }
                    ],
                },
            ),
        ],
        iam_policies=[
            IamPolicyRecord(
                resource="//cloudresourcemanager.googleapis.com/projects/test-project",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                bindings=[
                    IamBindingRecord(
                        role="roles/editor",
                        members=["serviceAccount:app-vm@p.iam.gserviceaccount.com"],
                    )
                ],
            )
        ],
    )

    res = analyze_attack_paths(snap)
    confirmed = [p for p in res.attack_paths if p.classification == PathClassification.CONFIRMED]
    assert len(confirmed) == 1
    path = confirmed[0]
    assert path.scenario_type == "PUBLIC_INGRESS_TO_VM_TO_IAM"
    assert path.risk_score == 94
    assert path.severity == "CRITICAL"
    assert path.score_breakdown is not None
    assert path.score_breakdown.exposure == 30
    assert path.score_breakdown.privilege == 30
    assert path.score_breakdown.reachability == 14
    assert path.score_breakdown.impact == 20
    assert len(path.steps) == 5
    assert all(step.verified for step in path.steps)
    assert all(edge.verified for edge in res.graph.edges)
    assert "not proof of active exploitation" in path.explanation


def test_vm_external_ip_alone_does_not_establish_internet_reachability() -> None:
    """External IP without firewall rules produces INCOMPLETE, never CONFIRMED internet path."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/vm-1",
                display_name="vm-1",
                asset_type="compute.googleapis.com/Instance",
                attributes={
                    "networkInterfaces": [
                        {
                            "network": "projects/p/global/networks/default",
                            "accessConfigs": [{"type": "ONE_TO_ONE_NAT", "natIP": "35.1.1.1"}],
                        }
                    ],
                    "serviceAccounts": [
                        {
                            "email": "vm-sa@p.iam.gserviceaccount.com",
                            "scopes": ["https://www.googleapis.com/auth/cloud-platform"],
                        }
                    ],
                },
            )
        ],
        iam_policies=[
            IamPolicyRecord(
                resource="//cloudresourcemanager.googleapis.com/projects/test-project",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                bindings=[
                    IamBindingRecord(
                        role="roles/editor",
                        members=["serviceAccount:vm-sa@p.iam.gserviceaccount.com"],
                    )
                ],
            )
        ],
    )

    res = analyze_attack_paths(snap)
    assert res.classification_counts.CONFIRMED == 0
    incomplete = [p for p in res.attack_paths if p.classification == PathClassification.INCOMPLETE]
    assert len(incomplete) == 1
    assert incomplete[0].risk_score is None
    assert incomplete[0].missing_evidence


def test_firewall_priority_deny_rule_blocks_allow_and_missing_priority_is_incomplete() -> None:
    """Higher-precedence DENY rule negates ALLOW; missing priority yields INCOMPLETE."""
    blocked_snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/deny-ssh-all",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "priority": 500,
                    "direction": "INGRESS",
                    "disabled": False,
                    "network": "projects/p/global/networks/default",
                    "sourceRanges": ["0.0.0.0/0"],
                    "denied": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/allow-ssh-all",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "priority": 1000,
                    "direction": "INGRESS",
                    "disabled": False,
                    "network": "projects/p/global/networks/default",
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/vm-blocked",
                asset_type="compute.googleapis.com/Instance",
                attributes={
                    "networkInterfaces": [
                        {
                            "network": "projects/p/global/networks/default",
                            "accessConfigs": [{"type": "ONE_TO_ONE_NAT", "natIP": "34.1.1.1"}],
                        }
                    ],
                    "serviceAccounts": [
                        {"email": "sa@p.iam.gserviceaccount.com", "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}
                    ],
                },
            ),
        ],
        iam_policies=[
            IamPolicyRecord(
                resource="//cloudresourcemanager.googleapis.com/projects/test-project",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                bindings=[IamBindingRecord(role="roles/owner", members=["serviceAccount:sa@p.iam.gserviceaccount.com"])],
            )
        ],
    )
    blocked_res = analyze_attack_paths(blocked_snap)
    assert blocked_res.classification_counts.CONFIRMED == 0

    missing_prio_snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/allow-no-prio",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "direction": "INGRESS",
                    "disabled": False,
                    "network": "projects/p/global/networks/default",
                    "sourceRanges": ["0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/vm-1",
                asset_type="compute.googleapis.com/Instance",
                attributes={
                    "networkInterfaces": [{"network": "projects/p/global/networks/default"}],
                    "serviceAccounts": [{"email": "sa@p.iam.gserviceaccount.com", "scopes": []}],
                },
            ),
        ]
    )
    missing_prio_res = analyze_attack_paths(missing_prio_snap)
    assert missing_prio_res.classification_counts.CONFIRMED == 0
    assert missing_prio_res.classification_counts.INCOMPLETE == 1
    assert "priority" in missing_prio_res.attack_paths[0].missing_evidence[0]


def test_disconnected_firewall_tag_or_network_produces_zero_vm_paths() -> None:
    """Firewall targeting different tag or VPC network does not link to VM."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/global/firewalls/allow-bastion",
                asset_type="compute.googleapis.com/Firewall",
                attributes={
                    "priority": 1000,
                    "direction": "INGRESS",
                    "disabled": False,
                    "network": "projects/p/global/networks/default",
                    "sourceRanges": ["0.0.0.0/0"],
                    "targetTags": ["bastion"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
            ),
            DetailedAssetResource(
                name="//compute.googleapis.com/projects/p/zones/us-central1-a/instances/internal-app",
                asset_type="compute.googleapis.com/Instance",
                network_tags=["internal"],
                attributes={
                    "networkInterfaces": [{"network": "projects/p/global/networks/default"}],
                    "serviceAccounts": [
                        {"email": "sa@p.iam.gserviceaccount.com", "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}
                    ],
                },
            ),
        ]
    )
    res = analyze_attack_paths(snap)
    assert res.attack_paths == []


def test_scenario_b_project_owner_path_is_potential() -> None:
    """Project-level roles/owner path must be classified as POTENTIAL (conditional on compromise)."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//serviceusage.googleapis.com/projects/123/services/cloudasset.googleapis.com",
                display_name="cloudasset.googleapis.com",
                asset_type="serviceusage.googleapis.com/Service",
                state="ENABLED",
            ),
            DetailedAssetResource(
                name="//cloudresourcemanager.googleapis.com/projects/test-project",
                display_name="CloudGuardChange",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                state="ACTIVE",
            ),
        ],
        iam_policies=[
            IamPolicyRecord(
                resource="//cloudresourcemanager.googleapis.com/projects/test-project",
                asset_type="cloudresourcemanager.googleapis.com/Project",
                bindings=[
                    IamBindingRecord(role="roles/owner", members=["user:yuguhatwar@gmail.com"]),
                    IamBindingRecord(role="roles/cloudasset.viewer", members=["user:yuguhatwar@gmail.com"]),
                ],
            )
        ],
    )
    res = analyze_attack_paths(snap)
    assert res.classification_counts.CONFIRMED == 0
    assert res.classification_counts.POTENTIAL == 1
    path = res.attack_paths[0]
    assert path.scenario_type == "COMPROMISED_IDENTITY_TO_PRIVILEGED_ROLE"
    assert path.risk_score == 68
    assert path.severity == "HIGH"
    assert "identity compromise" in path.explanation.lower()
    # Enabled APIs must not create graph nodes
    assert not any("serviceusage.googleapis.com" in n.id for n in res.graph.nodes)


def test_scenario_c_storage_allusers_vs_allauthenticatedusers_and_incomplete_acl() -> None:
    """Differentiates allUsers (anonymous) vs allAuthenticatedUsers, and flags disabled UBLA as INCOMPLETE."""
    snap = _snapshot(
        resources=[
            DetailedAssetResource(
                name="//storage.googleapis.com/legacy-acl-bucket",
                display_name="legacy-acl-bucket",
                asset_type="storage.googleapis.com/Bucket",
                attributes={
                    "iamConfiguration": {
                        "uniformBucketLevelAccess": {"enabled": False},
                        "publicAccessPrevention": "inherited",
                    }
                },
            )
        ],
        iam_policies=[
            IamPolicyRecord(
                resource="//storage.googleapis.com/anon-bucket",
                asset_type="storage.googleapis.com/Bucket",
                bindings=[IamBindingRecord(role="roles/storage.objectViewer", members=["allUsers"])],
            ),
            IamPolicyRecord(
                resource="//storage.googleapis.com/google-auth-bucket",
                asset_type="storage.googleapis.com/Bucket",
                bindings=[IamBindingRecord(role="roles/storage.objectViewer", members=["allAuthenticatedUsers"])],
            ),
        ],
    )
    res = analyze_attack_paths(snap)
    anon = [p for p in res.attack_paths if p.entry_point == "allUsers"][0]
    gauth = [p for p in res.attack_paths if p.entry_point == "allAuthenticatedUsers"][0]
    incomplete = [p for p in res.attack_paths if p.classification == PathClassification.INCOMPLETE][0]

    assert anon.classification == PathClassification.CONFIRMED
    assert "anonymous" in anon.explanation.lower()
    assert gauth.classification == PathClassification.CONFIRMED
    assert "non-anonymous" in gauth.explanation.lower()
    assert anon.risk_score > gauth.risk_score
    assert incomplete.risk_score is None
    assert "legacy" in incomplete.missing_evidence[0].lower()


def test_api_attack_paths_endpoint_and_errors() -> None:
    """GET /api/v1/security/attack-paths enforces strict ADC and permission error handling."""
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
            ok_resp = client.get("/api/v1/security/attack-paths")

        with patch(
            "app.services.gcp_inventory_service.google.auth.default",
            side_effect=auth_exceptions.DefaultCredentialsError("Missing ADC"),
        ):
            adc_resp = client.get("/api/v1/security/attack-paths")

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
            perm_resp = client.get("/api/v1/security/attack-paths")
    finally:
        app.dependency_overrides.clear()

    assert ok_resp.status_code == 200
    payload = ok_resp.json()
    assert payload["classification_counts"]["POTENTIAL"] == 1
    assert payload["attack_paths"][0]["classification"] == "POTENTIAL"
    assert payload["graph"]["node_count"] >= 3

    assert adc_resp.status_code == 503
    assert adc_resp.json()["error"] == "gcp_authentication_error"

    assert perm_resp.status_code == 403
    assert perm_resp.json()["error"] == "gcp_permission_denied"
