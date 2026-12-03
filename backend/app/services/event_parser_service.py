"""Independent parsers and validators for Cloud Asset Feeds and Cloud Audit Logs."""

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple, Union

from app.schemas.events import (
    EventSourceType,
    NormalizedAssetFeedEvent,
    NormalizedAuditLogEvent,
)
from app.services.snapshot_comparison_service import (
    compute_config_hash,
    normalize_iam_bindings_for_storage,
    sanitize_snapshot_data,
)

MAX_PUBSUB_PAYLOAD_BYTES = 1_048_576
_PROJECT_IN_NAME_RE = re.compile(r"projects/([^/]+)")


class MalformedPubSubEventError(ValueError):
    """Raised when an incoming Pub/Sub message is invalid or unsupported."""


def _parse_iso_timestamp(raw: Any, fallback: Optional[datetime] = None) -> datetime:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, str) and raw.strip():
        cleaned = raw.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(cleaned)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    if fallback is not None:
        return fallback if fallback.tzinfo else fallback.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _resolve_project_id(
    candidates: List[Optional[str]],
    default_project_id: Optional[str],
) -> str:
    """Resolve non-numeric GCP project ID when available, else fallback cleanly."""
    configured = (default_project_id or "").strip()
    numeric_fallback: Optional[str] = None
    for cand in candidates:
        if not cand or not isinstance(cand, str):
            continue
        cleaned = cand.strip()
        extracted = _extract_project_candidate_from_path(cleaned)
        if extracted:
            cleaned = extracted
        elif "/" in cleaned:
            continue
        if not cleaned:
            continue
        if cleaned.isdigit():
            if numeric_fallback is None:
                numeric_fallback = cleaned
        else:
            return cleaned
    if configured:
        return configured
    if numeric_fallback:
        return numeric_fallback
    return "unknown-project"


def _extract_project_candidate_from_path(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    match = _PROJECT_IN_NAME_RE.search(path)
    return match.group(1) if match else None


def _extract_network_tags(data: Dict[str, Any]) -> List[str]:
    raw_tags = data.get("tags")
    if isinstance(raw_tags, dict) and isinstance(raw_tags.get("items"), list):
        return sorted(str(t) for t in raw_tags["items"] if str(t).strip())
    if isinstance(raw_tags, list):
        return sorted(str(t) for t in raw_tags if str(t).strip())
    return []


def _extract_labels(data: Dict[str, Any]) -> Dict[str, str]:
    raw_labels = data.get("labels")
    if isinstance(raw_labels, dict):
        return {str(k): str(v) for k, v in raw_labels.items()}
    return {}


def _extract_display_name(asset_name: str, data: Dict[str, Any]) -> Optional[str]:
    for key in ("name", "displayName", "id"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:512]
    tail = asset_name.rstrip("/").rsplit("/", 1)[-1]
    return tail[:512] if tail else None


def _build_asset_feed_event(
    payload: Dict[str, Any],
    pubsub_message_id: str,
    publish_time: Optional[datetime],
    default_project_id: Optional[str],
) -> NormalizedAssetFeedEvent:
    asset = payload.get("asset")
    if not isinstance(asset, dict):
        raise MalformedPubSubEventError("Cloud Asset Feed payload missing 'asset' object.")

    resource_name = str(asset.get("name") or "").strip()
    asset_type = str(asset.get("assetType") or "").strip()
    if not resource_name or not asset_type:
        raise MalformedPubSubEventError(
            "Cloud Asset Feed 'asset' missing required 'name' or 'assetType'."
        )

    window = payload.get("window") if isinstance(payload.get("window"), dict) else {}
    window_start_raw = window.get("startTime")
    event_ts = _parse_iso_timestamp(window_start_raw, fallback=publish_time)
    deleted = bool(payload.get("deleted", False))

    resource_obj = asset.get("resource") if isinstance(asset.get("resource"), dict) else None
    iam_obj = asset.get("iamPolicy") if isinstance(asset.get("iamPolicy"), dict) else None
    has_resource = resource_obj is not None
    has_iam = iam_obj is not None

    event_source = (
        EventSourceType.ASSET_IAM_FEED
        if (has_iam and not has_resource)
        else EventSourceType.ASSET_RESOURCE_FEED
    )

    raw_data = (
        dict(resource_obj.get("data"))
        if resource_obj and isinstance(resource_obj.get("data"), dict)
        else {}
    )
    sanitized_attrs = sanitize_snapshot_data(raw_data)
    location = (
        str(resource_obj.get("location")).strip()
        if resource_obj and resource_obj.get("location")
        else (str(sanitized_attrs.get("location")).strip() if sanitized_attrs.get("location") else None)
    )
    raw_state = sanitized_attrs.get("state") or sanitized_attrs.get("status")
    state = str(raw_state).strip() if isinstance(raw_state, str) and raw_state.strip() else None

    raw_bindings = (
        list(iam_obj.get("bindings"))
        if iam_obj and isinstance(iam_obj.get("bindings"), list)
        else []
    )
    iam_bindings = normalize_iam_bindings_for_storage(raw_bindings)

    ancestors = asset.get("ancestors") if isinstance(asset.get("ancestors"), list) else []
    project_candidates: List[Optional[str]] = [
        _extract_project_candidate_from_path(resource_name),
        resource_obj.get("parent") if resource_obj else None,
        sanitized_attrs.get("projectId") if isinstance(sanitized_attrs.get("projectId"), str) else None,
        *[str(a) for a in ancestors if isinstance(a, str)],
    ]
    project_id = _resolve_project_id(project_candidates, default_project_id)

    display_name = _extract_display_name(resource_name, sanitized_attrs)
    labels = _extract_labels(sanitized_attrs)
    network_tags = _extract_network_tags(sanitized_attrs)

    payload_hash = compute_config_hash(
        {
            "asset_type": asset_type,
            "display_name": display_name,
            "location": location,
            "state": state,
            "deleted": deleted,
        },
        sanitized_attrs,
        iam_bindings,
    )
    dedup_seed = (
        f"{event_source.value}|{project_id}|{resource_name}|"
        f"{window_start_raw or pubsub_message_id}|{deleted}|{payload_hash}"
    )
    dedup_key = f"asset:{hashlib.sha256(dedup_seed.encode('utf-8')).hexdigest()[:48]}"

    return NormalizedAssetFeedEvent(
        pubsub_message_id=pubsub_message_id,
        dedup_key=dedup_key,
        event_source=event_source,
        project_id=project_id,
        resource_name=resource_name,
        display_name=display_name,
        asset_type=asset_type,
        location=location,
        state=state,
        project=f"projects/{project_id}",
        labels=labels,
        network_tags=network_tags,
        attributes=sanitized_attrs,
        iam_bindings=iam_bindings,
        has_resource_payload=has_resource,
        has_iam_policy_payload=has_iam,
        deleted=deleted,
        event_timestamp=event_ts,
    )


def _build_audit_log_event(
    payload: Dict[str, Any],
    pubsub_message_id: str,
    publish_time: Optional[datetime],
    default_project_id: Optional[str],
) -> NormalizedAuditLogEvent:
    proto = payload.get("protoPayload")
    if not isinstance(proto, dict):
        raise MalformedPubSubEventError("Cloud Audit Log payload missing 'protoPayload' object.")

    sanitized_proto = sanitize_snapshot_data(proto)
    auth_info = (
        sanitized_proto.get("authenticationInfo")
        if isinstance(sanitized_proto.get("authenticationInfo"), dict)
        else {}
    )
    actor_raw = auth_info.get("principalEmail")
    actor_email = str(actor_raw).strip() if isinstance(actor_raw, str) and actor_raw.strip() else None

    resource_name = str(sanitized_proto.get("resourceName") or "").strip()
    if not resource_name:
        raise MalformedPubSubEventError("Cloud Audit Log 'protoPayload' missing 'resourceName'.")

    method_raw = sanitized_proto.get("methodName")
    method_name = str(method_raw).strip() if isinstance(method_raw, str) and method_raw.strip() else None
    service_raw = sanitized_proto.get("serviceName")
    service_name = str(service_raw).strip() if isinstance(service_raw, str) and service_raw.strip() else None

    res_meta = payload.get("resource") if isinstance(payload.get("resource"), dict) else {}
    res_labels = res_meta.get("labels") if isinstance(res_meta.get("labels"), dict) else {}
    log_name = payload.get("logName") if isinstance(payload.get("logName"), str) else ""

    project_id = _resolve_project_id(
        [
            res_labels.get("project_id") if isinstance(res_labels.get("project_id"), str) else None,
            _extract_project_candidate_from_path(log_name),
            _extract_project_candidate_from_path(resource_name),
        ],
        default_project_id,
    )

    event_ts = _parse_iso_timestamp(
        payload.get("timestamp") or payload.get("receiveTimestamp"),
        fallback=publish_time,
    )
    insert_id = str(payload.get("insertId") or "").strip()
    dedup_seed = f"AUDIT_LOG|{project_id}|{insert_id or pubsub_message_id}|{resource_name}"
    dedup_key = f"audit:{hashlib.sha256(dedup_seed.encode('utf-8')).hexdigest()[:48]}"

    return NormalizedAuditLogEvent(
        pubsub_message_id=pubsub_message_id,
        dedup_key=dedup_key,
        event_source=EventSourceType.AUDIT_LOG,
        project_id=project_id,
        resource_name=resource_name,
        actor_email=actor_email,
        method_name=method_name,
        service_name=service_name,
        event_timestamp=event_ts,
    )


def parse_pubsub_event_payload(
    raw_data: bytes,
    pubsub_message_id: str,
    publish_time: Optional[datetime] = None,
    default_project_id: Optional[str] = None,
) -> Union[NormalizedAssetFeedEvent, NormalizedAuditLogEvent]:
    """Decode and validate an incoming Pub/Sub message into an Asset Feed or Audit Log event."""
    if not raw_data:
        raise MalformedPubSubEventError("Pub/Sub message payload is empty.")
    if len(raw_data) > MAX_PUBSUB_PAYLOAD_BYTES:
        raise MalformedPubSubEventError(
            f"Pub/Sub message payload exceeds max allowed size ({MAX_PUBSUB_PAYLOAD_BYTES} bytes)."
        )

    try:
        decoded = json.loads(raw_data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedPubSubEventError(f"Invalid UTF-8 JSON payload: {exc}") from exc

    if not isinstance(decoded, dict):
        raise MalformedPubSubEventError("Pub/Sub message JSON root must be an object.")

    if "asset" in decoded:
        return _build_asset_feed_event(
            payload=decoded,
            pubsub_message_id=pubsub_message_id,
            publish_time=publish_time,
            default_project_id=default_project_id,
        )

    if "protoPayload" in decoded:
        return _build_audit_log_event(
            payload=decoded,
            pubsub_message_id=pubsub_message_id,
            publish_time=publish_time,
            default_project_id=default_project_id,
        )

    raise MalformedPubSubEventError(
        "Unrecognized Pub/Sub event schema: expected Cloud Asset Feed ('asset') or Cloud Audit Log ('protoPayload')."
    )
