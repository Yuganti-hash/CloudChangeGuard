"""GCP Cloud Asset Inventory collection and normalization service."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import google.auth
from google.api_core import exceptions as google_exceptions
from google.auth import exceptions as auth_exceptions
from google.cloud import asset_v1
from google.protobuf.json_format import MessageToDict

from app.core.config import Settings
from app.core.exceptions import GCPInventoryError
from app.schemas.inventory import InventoryResource, InventoryResponse
from app.schemas.security import (
    DetailedAssetResource,
    IamBindingRecord,
    IamPolicyRecord,
    SecurityCollectionSnapshot,
)

SECURITY_RESOURCE_READ_MASK = (
    "name,assetType,displayName,location,state,project,"
    "labels,networkTags,versionedResources,additionalAttributes"
)


def _normalize_optional_str(value: Optional[str]) -> Optional[str]:
    """Return a stripped non-empty string, or None if blank/missing."""
    if value is None:
        return None
    cleaned = str(value).strip()
    return cleaned if cleaned else None


def normalize_asset_resource(raw_resource: Any) -> InventoryResource:
    """Convert a Cloud Asset Inventory ResourceSearchResult into InventoryResource."""
    name = _normalize_optional_str(getattr(raw_resource, "name", None)) or "unknown"
    display_name = _normalize_optional_str(getattr(raw_resource, "display_name", None))
    asset_type = (
        _normalize_optional_str(getattr(raw_resource, "asset_type", None))
        or "unknown"
    )
    location = _normalize_optional_str(getattr(raw_resource, "location", None))
    state = _normalize_optional_str(getattr(raw_resource, "state", None))
    project = _normalize_optional_str(getattr(raw_resource, "project", None))

    return InventoryResource(
        name=name,
        display_name=display_name,
        asset_type=asset_type,
        location=location,
        state=state,
        project=project,
    )


def _fetch_real_gcp_resources(
    project_id: str,
    asset_types: Optional[List[str]] = None,
) -> List[InventoryResource]:
    """Authenticate via ADC and query Cloud Asset Inventory read-only."""
    try:
        credentials, _ = google.auth.default()
    except (auth_exceptions.DefaultCredentialsError, auth_exceptions.RefreshError) as exc:
        raise GCPInventoryError(
            status_code=503,
            error_code="gcp_authentication_error",
            detail=(
                "Google Application Default Credentials (ADC) are missing, invalid, "
                "or expired. Run 'gcloud auth application-default login' and retry. "
                f"Details: {exc}"
            ),
        ) from exc

    client = asset_v1.AssetServiceClient(credentials=credentials)
    request: dict[str, Any] = {"scope": f"projects/{project_id}"}
    if asset_types:
        request["asset_types"] = asset_types

    try:
        pager = client.search_all_resources(request=request)
        return [normalize_asset_resource(item) for item in pager]
    except auth_exceptions.RefreshError as exc:
        raise GCPInventoryError(
            status_code=401,
            error_code="gcp_authentication_error",
            detail=(
                "ADC credentials could not be refreshed. "
                f"Re-authenticate with 'gcloud auth application-default login'. Details: {exc}"
            ),
        ) from exc
    except google_exceptions.PermissionDenied as exc:
        raise GCPInventoryError(
            status_code=403,
            error_code="gcp_permission_denied",
            detail=(
                f"Permission denied querying Cloud Asset Inventory for project "
                f"'{project_id}'. Verify roles/cloudasset.viewer and that "
                f"cloudasset.googleapis.com is enabled. Details: {exc.message}"
            ),
        ) from exc
    except google_exceptions.Unauthenticated as exc:
        raise GCPInventoryError(
            status_code=401,
            error_code="gcp_unauthenticated",
            detail=f"GCP rejected the provided ADC credentials: {exc.message}",
        ) from exc
    except google_exceptions.NotFound as exc:
        raise GCPInventoryError(
            status_code=404,
            error_code="gcp_project_not_found",
            detail=f"GCP project '{project_id}' was not found: {exc.message}",
        ) from exc
    except google_exceptions.InvalidArgument as exc:
        raise GCPInventoryError(
            status_code=400,
            error_code="gcp_invalid_request",
            detail=f"Invalid Cloud Asset Inventory request: {exc.message}",
        ) from exc
    except google_exceptions.GoogleAPICallError as exc:
        raise GCPInventoryError(
            status_code=502,
            error_code="gcp_api_error",
            detail=f"Google Cloud Asset Inventory API error: {exc}",
        ) from exc


def _get_mock_resources(
    project_id: str,
    asset_types: Optional[List[str]] = None,
) -> List[InventoryResource]:
    """Return deterministic sample inventory resources when GCP_INVENTORY_MODE=mock."""
    sample_resources = [
        InventoryResource(
            name=f"//storage.googleapis.com/{project_id}-audit-logs",
            display_name=f"{project_id}-audit-logs",
            asset_type="storage.googleapis.com/Bucket",
            location="us-central1",
            state=None,
            project=f"projects/{project_id}",
        ),
        InventoryResource(
            name=f"//compute.googleapis.com/projects/{project_id}/global/networks/default",
            display_name="default",
            asset_type="compute.googleapis.com/Network",
            location="global",
            state=None,
            project=f"projects/{project_id}",
        ),
        InventoryResource(
            name=f"//serviceusage.googleapis.com/projects/{project_id}/services/cloudasset.googleapis.com",
            display_name="cloudasset.googleapis.com",
            asset_type="serviceusage.googleapis.com/Service",
            location="global",
            state="ENABLED",
            project=f"projects/{project_id}",
        ),
    ]
    if asset_types:
        allowed = set(asset_types)
        return [res for res in sample_resources if res.asset_type in allowed]
    return sample_resources


def collect_project_inventory(
    settings: Settings,
    asset_types: Optional[List[str]] = None,
) -> InventoryResponse:
    """Collect and normalize GCP inventory according to configured mode."""
    mode = settings.gcp_inventory_mode.strip().lower()
    if mode not in {"real", "mock"}:
        raise GCPInventoryError(
            status_code=400,
            error_code="invalid_inventory_mode",
            detail=(
                f"Unsupported GCP_INVENTORY_MODE '{settings.gcp_inventory_mode}'. "
                "Expected 'real' or 'mock'."
            ),
        )

    project_id = settings.gcp_project_id.strip()
    if mode == "real":
        if not project_id:
            raise GCPInventoryError(
                status_code=400,
                error_code="missing_gcp_project_id",
                detail="GCP_PROJECT_ID must be configured when GCP_INVENTORY_MODE=real.",
            )
        resources = _fetch_real_gcp_resources(project_id=project_id, asset_types=asset_types)
    else:
        effective_project = project_id or "mock-gcp-project"
        project_id = effective_project
        resources = _get_mock_resources(project_id=effective_project, asset_types=asset_types)

    resource_types = sorted({res.asset_type for res in resources if res.asset_type})
    resource_names = [res.name for res in resources]
    locations = sorted({res.location for res in resources if res.location})

    return InventoryResponse(
        project_id=project_id,
        mode=mode,
        collection_timestamp=datetime.now(timezone.utc),
        total_resource_count=len(resources),
        resource_types=resource_types,
        resource_names=resource_names,
        locations=locations,
        resources=resources,
    )


def _extract_versioned_attributes(raw_resource: Any) -> Dict[str, Any]:
    """Extract configuration attributes from ResourceSearchResult.versioned_resources."""
    pb = getattr(raw_resource, "_pb", None)
    if pb is not None:
        raw_dict = MessageToDict(pb)
        versioned = raw_dict.get("versionedResources") or []
        if isinstance(versioned, list) and versioned:
            first_resource = versioned[0].get("resource")
            if isinstance(first_resource, dict):
                return first_resource
        additional = raw_dict.get("additionalAttributes")
        if isinstance(additional, dict):
            return additional
        return {}

    versioned_attr = getattr(raw_resource, "versioned_resources", None) or []
    if versioned_attr:
        first = versioned_attr[0]
        resource_data = getattr(first, "resource", None)
        if isinstance(resource_data, dict):
            return resource_data
        if resource_data is not None:
            try:
                return dict(resource_data)
            except (TypeError, ValueError):
                pass
    direct_attrs = getattr(raw_resource, "attributes", None)
    if isinstance(direct_attrs, dict):
        return direct_attrs
    return {}


def normalize_detailed_asset(raw_resource: Any) -> DetailedAssetResource:
    """Convert a ResourceSearchResult (with read_mask) into DetailedAssetResource."""
    base = normalize_asset_resource(raw_resource)
    raw_labels = getattr(raw_resource, "labels", None) or {}
    labels = {str(k): str(v) for k, v in dict(raw_labels).items()}
    raw_tags = getattr(raw_resource, "network_tags", None) or []
    network_tags = [str(tag) for tag in raw_tags]
    attributes = _extract_versioned_attributes(raw_resource)

    return DetailedAssetResource(
        name=base.name,
        display_name=base.display_name,
        asset_type=base.asset_type,
        location=base.location,
        state=base.state,
        project=base.project,
        labels=labels,
        network_tags=network_tags,
        attributes=attributes,
    )


def normalize_iam_policy(raw_policy: Any) -> IamPolicyRecord:
    """Convert an IamPolicySearchResult into a normalized IamPolicyRecord."""
    resource = _normalize_optional_str(getattr(raw_policy, "resource", None)) or "unknown"
    asset_type = (
        _normalize_optional_str(getattr(raw_policy, "asset_type", None)) or "unknown"
    )
    project = _normalize_optional_str(getattr(raw_policy, "project", None))
    policy_obj = getattr(raw_policy, "policy", None)
    raw_bindings = getattr(policy_obj, "bindings", None) or []

    bindings: List[IamBindingRecord] = []
    for binding in raw_bindings:
        role = _normalize_optional_str(getattr(binding, "role", None))
        members = [str(m) for m in (getattr(binding, "members", None) or [])]
        if role:
            bindings.append(IamBindingRecord(role=role, members=members))

    return IamPolicyRecord(
        resource=resource,
        asset_type=asset_type,
        project=project,
        bindings=bindings,
    )


def _fetch_real_security_snapshot(project_id: str) -> SecurityCollectionSnapshot:
    """Fetch read-only resources (with attributes) and IAM policies via ADC."""
    try:
        credentials, _ = google.auth.default()
    except (auth_exceptions.DefaultCredentialsError, auth_exceptions.RefreshError) as exc:
        raise GCPInventoryError(
            status_code=503,
            error_code="gcp_authentication_error",
            detail=(
                "Google Application Default Credentials (ADC) are missing, invalid, "
                "or expired. Run 'gcloud auth application-default login' and retry. "
                f"Details: {exc}"
            ),
        ) from exc

    client = asset_v1.AssetServiceClient(credentials=credentials)
    scope = f"projects/{project_id}"
    permission_gaps: List[str] = []

    try:
        resource_pager = client.search_all_resources(
            request={"scope": scope, "read_mask": SECURITY_RESOURCE_READ_MASK}
        )
        resources = [normalize_detailed_asset(item) for item in resource_pager]
    except auth_exceptions.RefreshError as exc:
        raise GCPInventoryError(
            status_code=401,
            error_code="gcp_authentication_error",
            detail=(
                "ADC credentials could not be refreshed. "
                f"Re-authenticate with 'gcloud auth application-default login'. Details: {exc}"
            ),
        ) from exc
    except google_exceptions.PermissionDenied as exc:
        raise GCPInventoryError(
            status_code=403,
            error_code="gcp_permission_denied",
            detail=(
                f"Permission denied querying Cloud Asset Inventory resources for project "
                f"'{project_id}'. Verify roles/cloudasset.viewer and that "
                f"cloudasset.googleapis.com is enabled. Details: {exc.message}"
            ),
        ) from exc
    except google_exceptions.Unauthenticated as exc:
        raise GCPInventoryError(
            status_code=401,
            error_code="gcp_unauthenticated",
            detail=f"GCP rejected the provided ADC credentials: {exc.message}",
        ) from exc
    except google_exceptions.NotFound as exc:
        raise GCPInventoryError(
            status_code=404,
            error_code="gcp_project_not_found",
            detail=f"GCP project '{project_id}' was not found: {exc.message}",
        ) from exc
    except google_exceptions.InvalidArgument as exc:
        raise GCPInventoryError(
            status_code=400,
            error_code="gcp_invalid_request",
            detail=f"Invalid Cloud Asset Inventory request: {exc.message}",
        ) from exc
    except google_exceptions.GoogleAPICallError as exc:
        raise GCPInventoryError(
            status_code=502,
            error_code="gcp_api_error",
            detail=f"Google Cloud Asset Inventory API error: {exc}",
        ) from exc

    iam_policies: List[IamPolicyRecord] = []
    try:
        iam_pager = client.search_all_iam_policies(request={"scope": scope})
        iam_policies = [normalize_iam_policy(item) for item in iam_pager]
    except google_exceptions.PermissionDenied as exc:
        permission_gaps.append(
            "Permission denied calling searchAllIamPolicies "
            f"(requires cloudasset.assets.searchAllIamPolicies): {exc.message}"
        )
    except google_exceptions.GoogleAPICallError as exc:
        raise GCPInventoryError(
            status_code=502,
            error_code="gcp_api_error",
            detail=f"Google Cloud Asset Inventory IAM policy API error: {exc}",
        ) from exc

    return SecurityCollectionSnapshot(
        project_id=project_id,
        mode="real",
        collection_timestamp=datetime.now(timezone.utc),
        resources=resources,
        iam_policies=iam_policies,
        permission_gaps=permission_gaps,
    )


def _get_mock_security_snapshot(project_id: str) -> SecurityCollectionSnapshot:
    """Return deterministic sample snapshot when GCP_INVENTORY_MODE=mock."""
    base_resources = _get_mock_resources(project_id=project_id)
    detailed = [
        DetailedAssetResource(
            name=res.name,
            display_name=res.display_name,
            asset_type=res.asset_type,
            location=res.location,
            state=res.state,
            project=res.project,
            attributes=(
                {
                    "iamConfiguration": {
                        "uniformBucketLevelAccess": {"enabled": False},
                        "publicAccessPrevention": "inherited",
                    }
                }
                if res.asset_type == "storage.googleapis.com/Bucket"
                else (
                    {"autoCreateSubnetworks": True}
                    if res.asset_type == "compute.googleapis.com/Network"
                    else {}
                )
            ),
        )
        for res in base_resources
    ]
    return SecurityCollectionSnapshot(
        project_id=project_id,
        mode="mock",
        collection_timestamp=datetime.now(timezone.utc),
        resources=detailed,
        iam_policies=[],
        permission_gaps=[],
    )


def collect_security_snapshot(settings: Settings) -> SecurityCollectionSnapshot:
    """Collect enriched resources and IAM policies for security rule evaluation."""
    mode = settings.gcp_inventory_mode.strip().lower()
    if mode not in {"real", "mock"}:
        raise GCPInventoryError(
            status_code=400,
            error_code="invalid_inventory_mode",
            detail=(
                f"Unsupported GCP_INVENTORY_MODE '{settings.gcp_inventory_mode}'. "
                "Expected 'real' or 'mock'."
            ),
        )

    project_id = settings.gcp_project_id.strip()
    if mode == "real":
        if not project_id:
            raise GCPInventoryError(
                status_code=400,
                error_code="missing_gcp_project_id",
                detail="GCP_PROJECT_ID must be configured when GCP_INVENTORY_MODE=real.",
            )
        return _fetch_real_security_snapshot(project_id=project_id)

    effective_project = project_id or "mock-gcp-project"
    return _get_mock_security_snapshot(project_id=effective_project)
