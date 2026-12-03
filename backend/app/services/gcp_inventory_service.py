"""GCP Cloud Asset Inventory collection, client reuse, and shared snapshot caching."""

from datetime import datetime, timezone
import logging
from threading import Lock
import time
from typing import Any, Dict, List, Optional, Tuple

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

logger = logging.getLogger(__name__)

SECURITY_RESOURCE_READ_MASK = (
    "name,assetType,displayName,location,state,project,"
    "labels,networkTags,versionedResources,additionalAttributes"
)

_CLIENT_LOCK = Lock()
_CACHED_CREDENTIALS: Optional[Any] = None
_CACHED_ASSET_CLIENT: Optional[asset_v1.AssetServiceClient] = None
_CACHED_CLIENT_SIGNATURE: Optional[Tuple[int, int]] = None

_CACHE_LOCK = Lock()
_INVENTORY_CACHE: Dict[Tuple[Any, ...], Tuple[InventoryResponse, float]] = {}
_SECURITY_SNAPSHOT_CACHE: Dict[
    Tuple[Any, ...], Tuple[SecurityCollectionSnapshot, float]
] = {}
_INFLIGHT_LOCKS: Dict[Tuple[Any, ...], Lock] = {}


def _provider_signature() -> Tuple[int, int]:
    """Identify active auth/client factories so test mocks remain cleanly isolated."""
    return (id(google.auth.default), id(asset_v1.AssetServiceClient))


def reset_gcp_client_cache() -> None:
    """Clear cached ADC credentials and AssetServiceClient instance."""
    global _CACHED_CREDENTIALS, _CACHED_ASSET_CLIENT, _CACHED_CLIENT_SIGNATURE
    with _CLIENT_LOCK:
        _CACHED_CREDENTIALS = None
        _CACHED_ASSET_CLIENT = None
        _CACHED_CLIENT_SIGNATURE = None


def clear_inventory_cache() -> None:
    """Clear shared in-memory inventory and security snapshot caches."""
    with _CACHE_LOCK:
        _INVENTORY_CACHE.clear()
        _SECURITY_SNAPSHOT_CACHE.clear()


def _get_inflight_lock(key: Tuple[Any, ...]) -> Lock:
    """Return a dedicated per-key lock to coalesce concurrent cold GCP fetches."""
    with _CACHE_LOCK:
        lock = _INFLIGHT_LOCKS.get(key)
        if lock is None:
            lock = Lock()
            _INFLIGHT_LOCKS[key] = lock
        return lock


def get_reusable_asset_client() -> asset_v1.AssetServiceClient:
    """Return a cached AssetServiceClient backed by reusable ADC credentials."""
    global _CACHED_CREDENTIALS, _CACHED_ASSET_CLIENT, _CACHED_CLIENT_SIGNATURE
    signature = _provider_signature()

    with _CLIENT_LOCK:
        if _CACHED_ASSET_CLIENT is not None and _CACHED_CLIENT_SIGNATURE == signature:
            return _CACHED_ASSET_CLIENT

        try:
            credentials, _ = google.auth.default()
        except (
            auth_exceptions.DefaultCredentialsError,
            auth_exceptions.RefreshError,
        ) as exc:
            logger.warning("GCP ADC load failed: %s", type(exc).__name__)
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
        _CACHED_CREDENTIALS = credentials
        _CACHED_ASSET_CLIENT = client
        _CACHED_CLIENT_SIGNATURE = signature
        logger.info("Initialized reusable GCP ADC credentials and AssetServiceClient.")
        return client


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
    """Authenticate via reusable ADC client and query Cloud Asset Inventory read-only."""
    client = get_reusable_asset_client()
    request: dict[str, Any] = {"scope": f"projects/{project_id}"}
    if asset_types:
        request["asset_types"] = asset_types

    started = time.perf_counter()
    try:
        pager = client.search_all_resources(request=request)
        resources = [normalize_asset_resource(item) for item in pager]
        elapsed_ms = (time.perf_counter() - started) * 1000
        logger.info(
            "Fetched %d GCP inventory resource(s) for project '%s' in %.0f ms.",
            len(resources),
            project_id,
            elapsed_ms,
        )
        return resources
    except auth_exceptions.RefreshError as exc:
        reset_gcp_client_cache()
        logger.warning("GCP ADC token refresh failed for project '%s'.", project_id)
        raise GCPInventoryError(
            status_code=401,
            error_code="gcp_authentication_error",
            detail=(
                "ADC credentials could not be refreshed. "
                f"Re-authenticate with 'gcloud auth application-default login'. Details: {exc}"
            ),
        ) from exc
    except google_exceptions.PermissionDenied as exc:
        logger.warning("GCP permission denied querying project '%s'.", project_id)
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
        reset_gcp_client_cache()
        logger.warning("GCP rejected ADC credentials for project '%s'.", project_id)
        raise GCPInventoryError(
            status_code=401,
            error_code="gcp_unauthenticated",
            detail=f"GCP rejected the provided ADC credentials: {exc.message}",
        ) from exc
    except google_exceptions.NotFound as exc:
        logger.warning("GCP project '%s' not found.", project_id)
        raise GCPInventoryError(
            status_code=404,
            error_code="gcp_project_not_found",
            detail=f"GCP project '{project_id}' was not found: {exc.message}",
        ) from exc
    except google_exceptions.InvalidArgument as exc:
        logger.warning("Invalid Cloud Asset Inventory request for project '%s'.", project_id)
        raise GCPInventoryError(
            status_code=400,
            error_code="gcp_invalid_request",
            detail=f"Invalid Cloud Asset Inventory request: {exc.message}",
        ) from exc
    except google_exceptions.GoogleAPICallError as exc:
        logger.error("GCP Cloud Asset Inventory API error for project '%s': %s", project_id, type(exc).__name__)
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


def _build_inventory_response(
    project_id: str,
    mode: str,
    resources: List[InventoryResource],
    collection_timestamp: datetime,
    cache_status: str,
    cache_ttl_seconds: int,
) -> InventoryResponse:
    resource_types = sorted({res.asset_type for res in resources if res.asset_type})
    resource_names = [res.name for res in resources]
    locations = sorted({res.location for res in resources if res.location})

    return InventoryResponse(
        project_id=project_id,
        mode=mode,
        collection_timestamp=collection_timestamp,
        cache_status=cache_status,
        cache_ttl_seconds=cache_ttl_seconds,
        total_resource_count=len(resources),
        resource_types=resource_types,
        resource_names=resource_names,
        locations=locations,
        resources=resources,
    )


def _snapshot_to_inventory_resources(
    snapshot: SecurityCollectionSnapshot,
    asset_types: Optional[List[str]] = None,
) -> List[InventoryResource]:
    allowed = set(asset_types) if asset_types else None
    items: List[InventoryResource] = []
    for res in snapshot.resources:
        if allowed is not None and res.asset_type not in allowed:
            continue
        items.append(
            InventoryResource(
                name=res.name,
                display_name=res.display_name,
                asset_type=res.asset_type,
                location=res.location,
                state=res.state,
                project=res.project,
            )
        )
    return items


def _read_cached_inventory(
    inv_key: Tuple[Any, ...],
    sec_key: Tuple[Any, ...],
    asset_types: Optional[List[str]],
    ttl: int,
) -> Optional[InventoryResponse]:
    if ttl <= 0:
        return None
    now = time.monotonic()
    with _CACHE_LOCK:
        cached_inv = _INVENTORY_CACHE.get(inv_key)
        if cached_inv is not None:
            resp, expires_at = cached_inv
            if now < expires_at:
                return resp.model_copy(
                    update={"cache_status": "hit", "cache_ttl_seconds": ttl}
                )
            _INVENTORY_CACHE.pop(inv_key, None)

        cached_sec = _SECURITY_SNAPSHOT_CACHE.get(sec_key)
        if cached_sec is not None:
            snap, expires_at = cached_sec
            if now < expires_at:
                resources = _snapshot_to_inventory_resources(snap, asset_types=asset_types)
                return _build_inventory_response(
                    project_id=snap.project_id,
                    mode=snap.mode,
                    resources=resources,
                    collection_timestamp=snap.collection_timestamp,
                    cache_status="hit",
                    cache_ttl_seconds=ttl,
                )
            _SECURITY_SNAPSHOT_CACHE.pop(sec_key, None)
    return None


def collect_project_inventory(
    settings: Settings,
    asset_types: Optional[List[str]] = None,
    refresh: bool = False,
) -> InventoryResponse:
    """Collect and normalize GCP inventory with shared TTL caching and single-flight locking."""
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
    if mode == "real" and not project_id:
        raise GCPInventoryError(
            status_code=400,
            error_code="missing_gcp_project_id",
            detail="GCP_PROJECT_ID must be configured when GCP_INVENTORY_MODE=real.",
        )

    effective_project = project_id or "mock-gcp-project"
    ttl = max(0, int(settings.inventory_cache_ttl_seconds))
    sig = _provider_signature()
    asset_types_key = tuple(sorted(asset_types)) if asset_types else None
    inv_key = (effective_project, mode, asset_types_key, sig)
    sec_key = (effective_project, mode, sig)

    if not refresh:
        cached = _read_cached_inventory(inv_key, sec_key, asset_types, ttl)
        if cached is not None:
            logger.debug("Inventory cache hit for project '%s'.", effective_project)
            return cached

    inflight_lock = _get_inflight_lock(("inv", effective_project, mode, asset_types_key, sig))
    with inflight_lock:
        if not refresh:
            cached = _read_cached_inventory(inv_key, sec_key, asset_types, ttl)
            if cached is not None:
                logger.debug("Inventory cache coalesced hit for project '%s'.", effective_project)
                return cached

        if mode == "real":
            resources = _fetch_real_gcp_resources(
                project_id=effective_project,
                asset_types=asset_types,
            )
        else:
            resources = _get_mock_resources(
                project_id=effective_project,
                asset_types=asset_types,
            )

        now_utc = datetime.now(timezone.utc)
        response = _build_inventory_response(
            project_id=effective_project,
            mode=mode,
            resources=resources,
            collection_timestamp=now_utc,
            cache_status="bypassed" if refresh else "miss",
            cache_ttl_seconds=ttl,
        )

        if ttl > 0:
            expires_at = time.monotonic() + ttl
            with _CACHE_LOCK:
                _INVENTORY_CACHE[inv_key] = (response, expires_at)

        return response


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
    """Fetch read-only resources (with attributes) and IAM policies via reusable ADC client."""
    client = get_reusable_asset_client()
    scope = f"projects/{project_id}"
    permission_gaps: List[str] = []
    started = time.perf_counter()

    try:
        resource_pager = client.search_all_resources(
            request={"scope": scope, "read_mask": SECURITY_RESOURCE_READ_MASK}
        )
        resources = [normalize_detailed_asset(item) for item in resource_pager]
    except auth_exceptions.RefreshError as exc:
        reset_gcp_client_cache()
        logger.warning("GCP ADC token refresh failed during security scan for '%s'.", project_id)
        raise GCPInventoryError(
            status_code=401,
            error_code="gcp_authentication_error",
            detail=(
                "ADC credentials could not be refreshed. "
                f"Re-authenticate with 'gcloud auth application-default login'. Details: {exc}"
            ),
        ) from exc
    except google_exceptions.PermissionDenied as exc:
        logger.warning("GCP permission denied during security scan for '%s'.", project_id)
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
        reset_gcp_client_cache()
        logger.warning("GCP rejected ADC credentials during security scan for '%s'.", project_id)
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
        logger.error("GCP Cloud Asset API error during security scan for '%s': %s", project_id, type(exc).__name__)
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
        logger.error("GCP Cloud Asset IAM API error for '%s': %s", project_id, type(exc).__name__)
        raise GCPInventoryError(
            status_code=502,
            error_code="gcp_api_error",
            detail=f"Google Cloud Asset Inventory IAM policy API error: {exc}",
        ) from exc

    elapsed_ms = (time.perf_counter() - started) * 1000
    logger.info(
        "Collected security snapshot for '%s' (%d resources, %d IAM policies) in %.0f ms.",
        project_id,
        len(resources),
        len(iam_policies),
        elapsed_ms,
    )

    return SecurityCollectionSnapshot(
        project_id=project_id,
        mode="real",
        collection_timestamp=datetime.now(timezone.utc),
        cache_status="miss",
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
        cache_status="miss",
        resources=detailed,
        iam_policies=[],
        permission_gaps=[],
    )


def _read_cached_security_snapshot(
    sec_key: Tuple[Any, ...],
    ttl: int,
) -> Optional[SecurityCollectionSnapshot]:
    if ttl <= 0:
        return None
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _SECURITY_SNAPSHOT_CACHE.get(sec_key)
        if cached is None:
            return None
        snap, expires_at = cached
        if now < expires_at:
            return snap.model_copy(update={"cache_status": "hit"})
        _SECURITY_SNAPSHOT_CACHE.pop(sec_key, None)
    return None


def collect_security_snapshot(
    settings: Settings,
    refresh: bool = False,
) -> SecurityCollectionSnapshot:
    """Collect enriched resources and IAM policies with shared cache and single-flight lock."""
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
    if mode == "real" and not project_id:
        raise GCPInventoryError(
            status_code=400,
            error_code="missing_gcp_project_id",
            detail="GCP_PROJECT_ID must be configured when GCP_INVENTORY_MODE=real.",
        )

    effective_project = project_id or "mock-gcp-project"
    ttl = max(0, int(settings.inventory_cache_ttl_seconds))
    sig = _provider_signature()
    sec_key = (effective_project, mode, sig)

    if not refresh:
        cached = _read_cached_security_snapshot(sec_key, ttl)
        if cached is not None:
            logger.debug("Security snapshot cache hit for project '%s'.", effective_project)
            return cached

    inflight_lock = _get_inflight_lock(("sec", effective_project, mode, sig))
    with inflight_lock:
        if not refresh:
            cached = _read_cached_security_snapshot(sec_key, ttl)
            if cached is not None:
                logger.debug(
                    "Security snapshot cache coalesced hit for project '%s'.",
                    effective_project,
                )
                return cached

        if mode == "real":
            snapshot = _fetch_real_security_snapshot(project_id=effective_project)
        else:
            snapshot = _get_mock_security_snapshot(project_id=effective_project)

        if refresh:
            snapshot = snapshot.model_copy(update={"cache_status": "bypassed"})

        if ttl > 0:
            expires_at = time.monotonic() + ttl
            inv_resources = _snapshot_to_inventory_resources(snapshot)
            inv_resp = _build_inventory_response(
                project_id=snapshot.project_id,
                mode=snapshot.mode,
                resources=inv_resources,
                collection_timestamp=snapshot.collection_timestamp,
                cache_status=snapshot.cache_status,
                cache_ttl_seconds=ttl,
            )
            inv_key = (effective_project, mode, None, sig)
            with _CACHE_LOCK:
                _SECURITY_SNAPSHOT_CACHE[sec_key] = (snapshot, expires_at)
                _INVENTORY_CACHE[inv_key] = (inv_resp, expires_at)

        return snapshot
