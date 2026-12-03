"""Phase 2 PostgreSQL snapshot comparison, sanitization, and historical persistence service."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models import (
    AttackPathRecord,
    AuditActorCorrelation,
    ChangeEvent,
    CloudResource,
    ResourceSnapshot,
    ScanRun,
    SecurityFindingRecord,
)
from app.db.session import database_session, is_database_configured
from app.schemas.attack_path import AttackPathResponse
from app.schemas.inventory import InventoryResource, InventoryResponse
from app.schemas.security import (
    DetailedAssetResource,
    FindingStatus,
    IamBindingRecord,
    IamPolicyRecord,
    SecurityCollectionSnapshot,
    SecurityScanResponse,
)
from app.services.change_classification_service import classify_resource_change
from app.services.security_scan_service import evaluate_security_snapshot

logger = logging.getLogger(__name__)

_SYNC_LOCKS_GUARD = Lock()
_PROJECT_SYNC_LOCKS: Dict[str, Lock] = {}

_SENSITIVE_KEY_EXACT = {
    "access_token",
    "refresh_token",
    "id_token",
    "private_key",
    "private_key_data",
    "client_secret",
    "password",
    "passwd",
    "secret",
    "secrets",
    "credentials",
    "service_account_key",
    "api_key",
    "apikey",
    "oauth_token",
    "auth_token",
    "bearer_token",
}

_SENSITIVE_KEY_SUBSTRINGS = (
    "private_key",
    "access_token",
    "refresh_token",
    "client_secret",
    "password",
    "secret_key",
    "secret_value",
    "api_key",
)


def _get_project_lock(project_id: str) -> Lock:
    with _SYNC_LOCKS_GUARD:
        lock = _PROJECT_SYNC_LOCKS.get(project_id)
        if lock is None:
            lock = Lock()
            _PROJECT_SYNC_LOCKS[project_id] = lock
        return lock


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_KEY_EXACT:
        return True
    return any(sub in lowered for sub in _SENSITIVE_KEY_SUBSTRINGS)


def sanitize_snapshot_data(value: Any) -> Any:
    """Recursively sanitize sensitive values before storing snapshots in JSONB."""
    if isinstance(value, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = sanitize_snapshot_data(v)
        return sanitized
    if isinstance(value, list):
        return [sanitize_snapshot_data(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize_snapshot_data(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def normalize_iam_bindings_for_storage(bindings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return sorted, JSON-safe, sanitized IAM bindings list."""
    normalized: List[Dict[str, Any]] = []
    for item in bindings:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role", ""))
        members = sorted({str(m) for m in (item.get("members") or [])})
        if role:
            normalized.append({"role": role, "members": members})
    normalized.sort(key=lambda b: b["role"])
    return sanitize_snapshot_data(normalized)


def compute_config_hash(
    metadata: Dict[str, Any],
    attributes: Dict[str, Any],
    iam_bindings: List[Dict[str, Any]],
) -> str:
    """Compute a deterministic SHA-256 configuration digest."""
    canonical_payload = {
        "metadata": sanitize_snapshot_data(metadata),
        "attributes": sanitize_snapshot_data(attributes),
        "iam_bindings": normalize_iam_bindings_for_storage(iam_bindings),
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_state_diff(
    before_state: Optional[Dict[str, Any]],
    after_state: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Produce a sorted list of changed top-level/attribute fields between two states."""
    before = before_state or {}
    after = after_state or {}
    keys = sorted(set(before.keys()) | set(after.keys()))
    changes: List[Dict[str, Any]] = []
    for key in keys:
        b_val = before.get(key)
        a_val = after.get(key)
        if b_val == a_val:
            continue
        if isinstance(b_val, dict) and isinstance(a_val, dict):
            subkeys = sorted(set(b_val.keys()) | set(a_val.keys()))
            for sub in subkeys:
                if b_val.get(sub) != a_val.get(sub):
                    changes.append(
                        {
                            "field": f"{key}.{sub}",
                            "before": b_val.get(sub),
                            "after": a_val.get(sub),
                        }
                    )
        else:
            changes.append(
                {
                    "field": key,
                    "before": b_val,
                    "after": a_val,
                }
            )
    return changes


def _match_iam_bindings_for_resource(
    project_id: str,
    resource_name: str,
    asset_type: str,
    iam_policies: List[IamPolicyRecord],
) -> List[Dict[str, Any]]:
    """Extract normalized IAM bindings associated with a resource or project."""
    candidates = {resource_name}
    if asset_type == "cloudresourcemanager.googleapis.com/Project":
        candidates.add(f"projects/{project_id}")
        candidates.add(f"//cloudresourcemanager.googleapis.com/projects/{project_id}")

    merged: List[Dict[str, Any]] = []
    for policy in iam_policies:
        if policy.resource in candidates or (
            asset_type == "cloudresourcemanager.googleapis.com/Project"
            and policy.asset_type == "cloudresourcemanager.googleapis.com/Project"
            and (policy.project == f"projects/{project_id}" or policy.resource.endswith(f"/{project_id}"))
        ):
            for binding in policy.bindings:
                merged.append({"role": binding.role, "members": list(binding.members)})
    return normalize_iam_bindings_for_storage(merged)


def _latest_snapshot_for_resource(
    session: Session,
    resource_id: str,
    scan_type: Optional[str] = None,
) -> Optional[ResourceSnapshot]:
    stmt = select(ResourceSnapshot).where(ResourceSnapshot.resource_id == resource_id)
    if scan_type is not None:
        stmt = stmt.join(ScanRun, ResourceSnapshot.scan_run_id == ScanRun.id).where(
            ScanRun.scan_type == scan_type
        )
    stmt = stmt.order_by(desc(ResourceSnapshot.captured_at)).limit(1)
    return session.scalar(stmt)


def _build_state_payload(
    resource_name: str,
    display_name: Optional[str],
    asset_type: str,
    location: Optional[str],
    state: Optional[str],
    project: Optional[str],
    labels: Dict[str, str],
    network_tags: List[str],
    attributes: Dict[str, Any],
    iam_bindings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return sanitize_snapshot_data(
        {
            "resource_name": resource_name,
            "display_name": display_name,
            "asset_type": asset_type,
            "location": location,
            "state": state,
            "project": project,
            "labels": dict(labels or {}),
            "network_tags": sorted(str(t) for t in (network_tags or [])),
            "attributes": dict(attributes or {}),
            "iam_bindings": normalize_iam_bindings_for_storage(iam_bindings),
        }
    )


def _state_from_db_records(
    res: CloudResource,
    snap: Optional[ResourceSnapshot],
) -> Dict[str, Any]:
    attrs = dict(snap.attributes) if snap and isinstance(snap.attributes, dict) else {}
    bindings = list(snap.iam_bindings) if snap and isinstance(snap.iam_bindings, list) else []
    return _build_state_payload(
        resource_name=res.resource_name,
        display_name=res.display_name,
        asset_type=res.asset_type,
        location=res.location,
        state=res.state,
        project=f"projects/{res.project_id}",
        labels={},
        network_tags=[],
        attributes=attrs,
        iam_bindings=bindings,
    )


def record_failed_scan_run(
    settings: Settings,
    project_id: str,
    scan_type: str,
    scan_mode: str,
    error_message: str,
    started_at: Optional[datetime] = None,
) -> Optional[str]:
    """Persist a failed scan_runs row without touching cloud_resources deletion flags."""
    if not is_database_configured(settings):
        return None
    now = datetime.now(timezone.utc)
    started = started_at or now
    safe_project = project_id.strip() or "unknown-project"
    with _get_project_lock(safe_project):
        with database_session(settings) as session:
            run = ScanRun(
                project_id=safe_project,
                scan_type=scan_type,
                scan_mode=scan_mode,
                status="failed",
                resource_count=0,
                started_at=started,
                completed_at=now,
                error_message=error_message[:2000],
            )
            session.add(run)
            session.flush()
            return run.id


def _create_change_event_record(
    session: Session,
    project_id: str,
    resource: CloudResource,
    scan_run_id: str,
    action: str,
    before_state: Optional[Dict[str, Any]],
    after_state: Optional[Dict[str, Any]],
    event_ts: datetime,
    actor_email: Optional[str] = None,
    event_source: Optional[str] = None,
) -> ChangeEvent:
    diff_fields = compute_state_diff(before_state, after_state)
    classification = classify_resource_change(
        project_id=project_id,
        action=action,
        before_state=before_state,
        after_state=after_state,
        changed_fields=diff_fields,
    )
    summary = {
        "action": action,
        "resource_name": resource.resource_name,
        "asset_type": resource.asset_type,
        "changed_fields": diff_fields,
        "classification_reasons": classification.reasons,
        "findings_introduced": classification.findings_introduced,
        "findings_resolved": classification.findings_resolved,
        "evidence": classification.evidence,
    }
    if event_source:
        summary["event_source"] = event_source
    event = ChangeEvent(
        project_id=project_id,
        resource_id=resource.id,
        scan_run_id=scan_run_id,
        action=action,
        classification=classification.classification,
        before_state=sanitize_snapshot_data(before_state) if before_state is not None else None,
        after_state=sanitize_snapshot_data(after_state) if after_state is not None else None,
        diff_summary=sanitize_snapshot_data(summary),
        risk_delta=classification.risk_delta,
        actor_email=actor_email,
        event_timestamp=event_ts,
    )
    session.add(event)
    return event


def _handle_deleted_resources(
    session: Session,
    project_id: str,
    existing_by_name: Dict[str, CloudResource],
    seen_names: set[str],
    scan_run_id: str,
    scan_ts: datetime,
    preferred_snapshot_scope: Optional[str] = None,
) -> int:
    deleted_count = 0
    for name, resource in existing_by_name.items():
        if name in seen_names or resource.is_deleted:
            continue
        prev_snap = _latest_snapshot_for_resource(
            session,
            resource.id,
            scan_type=preferred_snapshot_scope,
        ) or _latest_snapshot_for_resource(session, resource.id)
        before_state = _state_from_db_records(resource, prev_snap)
        resource.is_deleted = True
        _create_change_event_record(
            session=session,
            project_id=project_id,
            resource=resource,
            scan_run_id=scan_run_id,
            action="DELETED",
            before_state=before_state,
            after_state=None,
            event_ts=scan_ts,
        )
        deleted_count += 1
    return deleted_count


def persist_inventory_scan(
    settings: Settings,
    inventory: InventoryResponse,
    is_complete_scan: bool = True,
    asset_types: Optional[List[str]] = None,
) -> Optional[str]:
    """Compare and persist normalized GCP inventory metadata in PostgreSQL."""
    if not is_database_configured(settings):
        return None

    scan_ts = inventory.collection_timestamp
    if scan_ts.tzinfo is None:
        scan_ts = scan_ts.replace(tzinfo=timezone.utc)
    now_ts = datetime.now(timezone.utc)
    allow_deletions = bool(is_complete_scan and not asset_types)

    with _get_project_lock(inventory.project_id):
        with database_session(settings) as session:
            scan_run = ScanRun(
                project_id=inventory.project_id,
                scan_type="inventory",
                scan_mode=inventory.mode,
                status="succeeded",
                resource_count=inventory.total_resource_count,
                started_at=scan_ts,
                completed_at=now_ts,
            )
            session.add(scan_run)
            session.flush()

            existing_rows = list(
                session.scalars(
                    select(CloudResource)
                    .where(CloudResource.project_id == inventory.project_id)
                    .with_for_update()
                ).all()
            )
            existing_by_name: Dict[str, CloudResource] = {
                row.resource_name: row for row in existing_rows
            }
            seen_names: set[str] = set()

            for item in inventory.resources:
                seen_names.add(item.name)
                metadata = {
                    "display_name": item.display_name,
                    "asset_type": item.asset_type,
                    "location": item.location,
                    "state": item.state,
                }
                existing = existing_by_name.get(item.name)

                if existing is None:
                    resource = CloudResource(
                        project_id=inventory.project_id,
                        resource_name=item.name,
                        display_name=item.display_name,
                        asset_type=item.asset_type,
                        location=item.location,
                        state=item.state,
                        first_seen_at=scan_ts,
                        last_seen_at=scan_ts,
                        is_deleted=False,
                    )
                    session.add(resource)
                    session.flush()
                    existing_by_name[item.name] = resource

                    after_state = _build_state_payload(
                        resource_name=item.name,
                        display_name=item.display_name,
                        asset_type=item.asset_type,
                        location=item.location,
                        state=item.state,
                        project=item.project,
                        labels={},
                        network_tags=[],
                        attributes={},
                        iam_bindings=[],
                    )
                    cfg_hash = compute_config_hash(metadata, {}, [])
                    session.add(
                        ResourceSnapshot(
                            resource_id=resource.id,
                            scan_run_id=scan_run.id,
                            attributes={},
                            iam_bindings=[],
                            config_hash=cfg_hash,
                            captured_at=scan_ts,
                        )
                    )
                    _create_change_event_record(
                        session=session,
                        project_id=inventory.project_id,
                        resource=resource,
                        scan_run_id=scan_run.id,
                        action="CREATED",
                        before_state=None,
                        after_state=after_state,
                        event_ts=scan_ts,
                    )
                    continue

                prev_snap = _latest_snapshot_for_resource(session, existing.id)
                before_metadata = {
                    "display_name": existing.display_name,
                    "asset_type": existing.asset_type,
                    "location": existing.location,
                    "state": existing.state,
                }
                was_deleted = existing.is_deleted
                metadata_changed = before_metadata != metadata

                before_state = _state_from_db_records(existing, prev_snap)

                existing.display_name = item.display_name
                existing.asset_type = item.asset_type
                existing.location = item.location
                existing.state = item.state
                existing.last_seen_at = scan_ts
                existing.is_deleted = False

                carried_attrs = (
                    dict(prev_snap.attributes)
                    if prev_snap and isinstance(prev_snap.attributes, dict)
                    else {}
                )
                carried_bindings = (
                    list(prev_snap.iam_bindings)
                    if prev_snap and isinstance(prev_snap.iam_bindings, list)
                    else []
                )
                cfg_hash = compute_config_hash(metadata, carried_attrs, carried_bindings)

                if prev_snap is None or prev_snap.config_hash != cfg_hash or was_deleted:
                    session.add(
                        ResourceSnapshot(
                            resource_id=existing.id,
                            scan_run_id=scan_run.id,
                            attributes=carried_attrs,
                            iam_bindings=carried_bindings,
                            config_hash=cfg_hash,
                            captured_at=scan_ts,
                        )
                    )

                if was_deleted:
                    after_state = _build_state_payload(
                        resource_name=item.name,
                        display_name=item.display_name,
                        asset_type=item.asset_type,
                        location=item.location,
                        state=item.state,
                        project=item.project,
                        labels={},
                        network_tags=[],
                        attributes=carried_attrs,
                        iam_bindings=carried_bindings,
                    )
                    _create_change_event_record(
                        session=session,
                        project_id=inventory.project_id,
                        resource=existing,
                        scan_run_id=scan_run.id,
                        action="CREATED",
                        before_state=None,
                        after_state=after_state,
                        event_ts=scan_ts,
                    )
                elif metadata_changed:
                    after_state = _build_state_payload(
                        resource_name=item.name,
                        display_name=item.display_name,
                        asset_type=item.asset_type,
                        location=item.location,
                        state=item.state,
                        project=item.project,
                        labels={},
                        network_tags=[],
                        attributes=carried_attrs,
                        iam_bindings=carried_bindings,
                    )
                    _create_change_event_record(
                        session=session,
                        project_id=inventory.project_id,
                        resource=existing,
                        scan_run_id=scan_run.id,
                        action="MODIFIED",
                        before_state=before_state,
                        after_state=after_state,
                        event_ts=scan_ts,
                    )

            if allow_deletions:
                _handle_deleted_resources(
                    session=session,
                    project_id=inventory.project_id,
                    existing_by_name=existing_by_name,
                    seen_names=seen_names,
                    scan_run_id=scan_run.id,
                    scan_ts=scan_ts,
                )

            return scan_run.id


def _sync_security_findings(
    session: Session,
    project_id: str,
    scan_run_id: str,
    scan_response: SecurityScanResponse,
    scan_ts: datetime,
    is_complete_scan: bool,
) -> None:
    existing_rows = list(
        session.scalars(
            select(SecurityFindingRecord)
            .where(SecurityFindingRecord.project_id == project_id)
            .with_for_update()
        ).all()
    )
    by_key: Dict[Tuple[str, str], SecurityFindingRecord] = {
        (row.rule_id, row.affected_resource): row for row in existing_rows
    }
    active_keys: set[Tuple[str, str]] = set()

    for finding in scan_response.findings:
        key = (finding.rule_id, finding.affected_resource)
        active_keys.add(key)
        sanitized_evidence = sanitize_snapshot_data(finding.evidence)
        record = by_key.get(key)
        if record is None:
            session.add(
                SecurityFindingRecord(
                    project_id=project_id,
                    rule_id=finding.rule_id,
                    title=finding.title,
                    category=finding.category,
                    severity=finding.severity.value,
                    status="OPEN",
                    finding_status=finding.status.value,
                    risk_classification=finding.risk_classification,
                    affected_resource=finding.affected_resource,
                    asset_type=finding.asset_type,
                    evidence=sanitized_evidence,
                    explanation=finding.explanation,
                    remediation=finding.remediation,
                    first_detected_at=scan_ts,
                    last_seen_at=scan_ts,
                    resolved_at=None,
                    first_scan_run_id=scan_run_id,
                    last_scan_run_id=scan_run_id,
                )
            )
        else:
            record.title = finding.title
            record.category = finding.category
            record.severity = finding.severity.value
            record.status = "OPEN"
            record.finding_status = finding.status.value
            record.risk_classification = finding.risk_classification
            record.asset_type = finding.asset_type
            record.evidence = sanitized_evidence
            record.explanation = finding.explanation
            record.remediation = finding.remediation
            record.last_seen_at = scan_ts
            record.resolved_at = None
            record.last_scan_run_id = scan_run_id

    if is_complete_scan and not scan_response.permission_gaps:
        for key, record in by_key.items():
            if key not in active_keys and record.status != "RESOLVED":
                record.status = "RESOLVED"
                record.resolved_at = scan_ts
                record.last_scan_run_id = scan_run_id


def _persist_attack_paths(
    session: Session,
    project_id: str,
    scan_run_id: str,
    attack_path_response: AttackPathResponse,
    scan_ts: datetime,
) -> None:
    graph_dict = sanitize_snapshot_data(attack_path_response.graph.model_dump(mode="json"))
    for path in attack_path_response.attack_paths:
        session.add(
            AttackPathRecord(
                project_id=project_id,
                scan_run_id=scan_run_id,
                path_id=path.path_id,
                title=path.title,
                scenario_type=path.scenario_type,
                classification=path.classification.value,
                severity=path.severity,
                risk_score=path.risk_score,
                entry_point=path.entry_point,
                target_resource=path.target_resource,
                affected_resources=sanitize_snapshot_data(path.affected_resources),
                node_sequence=sanitize_snapshot_data(path.node_sequence),
                steps=sanitize_snapshot_data([s.model_dump(mode="json") for s in path.steps]),
                score_breakdown=(
                    sanitize_snapshot_data(path.score_breakdown.model_dump(mode="json"))
                    if path.score_breakdown is not None
                    else None
                ),
                missing_evidence=sanitize_snapshot_data(path.missing_evidence),
                explanation=path.explanation,
                remediation=path.remediation,
                graph_payload=graph_dict,
                captured_at=scan_ts,
            )
        )


def persist_security_snapshot_scan(
    settings: Settings,
    snapshot: SecurityCollectionSnapshot,
    scan_response: Optional[SecurityScanResponse] = None,
    attack_path_response: Optional[AttackPathResponse] = None,
    is_complete_scan: bool = True,
) -> Optional[str]:
    """Compare full security snapshots (attributes + IAM), persist diff events, findings, and attack paths."""
    if not is_database_configured(settings):
        return None

    scan_ts = snapshot.collection_timestamp
    if scan_ts.tzinfo is None:
        scan_ts = scan_ts.replace(tzinfo=timezone.utc)
    now_ts = datetime.now(timezone.utc)
    allow_deletions = bool(is_complete_scan and not snapshot.permission_gaps)

    with _get_project_lock(snapshot.project_id):
        with database_session(settings) as session:
            scan_run = ScanRun(
                project_id=snapshot.project_id,
                scan_type="security_snapshot",
                scan_mode=snapshot.mode,
                status="succeeded",
                resource_count=len(snapshot.resources),
                started_at=scan_ts,
                completed_at=now_ts,
            )
            session.add(scan_run)
            session.flush()

            existing_rows = list(
                session.scalars(
                    select(CloudResource)
                    .where(CloudResource.project_id == snapshot.project_id)
                    .with_for_update()
                ).all()
            )
            existing_by_name: Dict[str, CloudResource] = {
                row.resource_name: row for row in existing_rows
            }
            seen_names: set[str] = set()

            for res in snapshot.resources:
                seen_names.add(res.name)
                iam_bindings = _match_iam_bindings_for_resource(
                    project_id=snapshot.project_id,
                    resource_name=res.name,
                    asset_type=res.asset_type,
                    iam_policies=snapshot.iam_policies,
                )
                sanitized_attrs = sanitize_snapshot_data(res.attributes)
                metadata = {
                    "display_name": res.display_name,
                    "asset_type": res.asset_type,
                    "location": res.location,
                    "state": res.state,
                    "labels": dict(res.labels or {}),
                    "network_tags": sorted(str(t) for t in (res.network_tags or [])),
                }
                new_hash = compute_config_hash(metadata, sanitized_attrs, iam_bindings)
                after_state = _build_state_payload(
                    resource_name=res.name,
                    display_name=res.display_name,
                    asset_type=res.asset_type,
                    location=res.location,
                    state=res.state,
                    project=res.project,
                    labels=res.labels,
                    network_tags=res.network_tags,
                    attributes=sanitized_attrs,
                    iam_bindings=iam_bindings,
                )

                existing = existing_by_name.get(res.name)
                if existing is None:
                    resource = CloudResource(
                        project_id=snapshot.project_id,
                        resource_name=res.name,
                        display_name=res.display_name,
                        asset_type=res.asset_type,
                        location=res.location,
                        state=res.state,
                        first_seen_at=scan_ts,
                        last_seen_at=scan_ts,
                        is_deleted=False,
                    )
                    session.add(resource)
                    session.flush()
                    existing_by_name[res.name] = resource

                    session.add(
                        ResourceSnapshot(
                            resource_id=resource.id,
                            scan_run_id=scan_run.id,
                            attributes=sanitized_attrs,
                            iam_bindings=iam_bindings,
                            config_hash=new_hash,
                            captured_at=scan_ts,
                        )
                    )
                    _create_change_event_record(
                        session=session,
                        project_id=snapshot.project_id,
                        resource=resource,
                        scan_run_id=scan_run.id,
                        action="CREATED",
                        before_state=None,
                        after_state=after_state,
                        event_ts=scan_ts,
                    )
                    continue

                prev_full_snap = _latest_snapshot_for_resource(
                    session,
                    existing.id,
                    scan_type="security_snapshot",
                )
                prev_any_snap = prev_full_snap or _latest_snapshot_for_resource(session, existing.id)
                was_deleted = existing.is_deleted
                prev_basic_meta = {
                    "display_name": existing.display_name,
                    "asset_type": existing.asset_type,
                    "location": existing.location,
                    "state": existing.state,
                }
                curr_basic_meta = {
                    "display_name": res.display_name,
                    "asset_type": res.asset_type,
                    "location": res.location,
                    "state": res.state,
                }

                existing.display_name = res.display_name
                existing.asset_type = res.asset_type
                existing.location = res.location
                existing.state = res.state
                existing.last_seen_at = scan_ts
                existing.is_deleted = False

                if prev_full_snap is not None:
                    if prev_full_snap.config_hash == new_hash and not was_deleted:
                        # Duplicate snapshot configuration: store point-in-time snapshot without duplicate event.
                        session.add(
                            ResourceSnapshot(
                                resource_id=existing.id,
                                scan_run_id=scan_run.id,
                                attributes=sanitized_attrs,
                                iam_bindings=iam_bindings,
                                config_hash=new_hash,
                                captured_at=scan_ts,
                            )
                        )
                        continue

                    before_state = _state_from_db_records(existing, prev_full_snap)
                    # Preserve prior metadata before current overwrite for accurate before diff.
                    if prev_basic_meta != curr_basic_meta:
                        before_state["display_name"] = prev_basic_meta["display_name"]
                        before_state["asset_type"] = prev_basic_meta["asset_type"]
                        before_state["location"] = prev_basic_meta["location"]
                        before_state["state"] = prev_basic_meta["state"]

                    session.add(
                        ResourceSnapshot(
                            resource_id=existing.id,
                            scan_run_id=scan_run.id,
                            attributes=sanitized_attrs,
                            iam_bindings=iam_bindings,
                            config_hash=new_hash,
                            captured_at=scan_ts,
                        )
                    )
                    _create_change_event_record(
                        session=session,
                        project_id=snapshot.project_id,
                        resource=existing,
                        scan_run_id=scan_run.id,
                        action="CREATED" if was_deleted else "MODIFIED",
                        before_state=None if was_deleted else before_state,
                        after_state=after_state,
                        event_ts=scan_ts,
                    )
                else:
                    # Previously discovered only via basic inventory scan; establish first full baseline cleanly.
                    session.add(
                        ResourceSnapshot(
                            resource_id=existing.id,
                            scan_run_id=scan_run.id,
                            attributes=sanitized_attrs,
                            iam_bindings=iam_bindings,
                            config_hash=new_hash,
                            captured_at=scan_ts,
                        )
                    )
                    if was_deleted:
                        _create_change_event_record(
                            session=session,
                            project_id=snapshot.project_id,
                            resource=existing,
                            scan_run_id=scan_run.id,
                            action="CREATED",
                            before_state=None,
                            after_state=after_state,
                            event_ts=scan_ts,
                        )
                    elif prev_basic_meta != curr_basic_meta:
                        before_state = _state_from_db_records(existing, prev_any_snap)
                        before_state.update(prev_basic_meta)
                        _create_change_event_record(
                            session=session,
                            project_id=snapshot.project_id,
                            resource=existing,
                            scan_run_id=scan_run.id,
                            action="MODIFIED",
                            before_state=before_state,
                            after_state=after_state,
                            event_ts=scan_ts,
                        )

            if allow_deletions:
                _handle_deleted_resources(
                    session=session,
                    project_id=snapshot.project_id,
                    existing_by_name=existing_by_name,
                    seen_names=seen_names,
                    scan_run_id=scan_run.id,
                    scan_ts=scan_ts,
                    preferred_snapshot_scope="security_snapshot",
                )

            if scan_response is not None:
                _sync_security_findings(
                    session=session,
                    project_id=snapshot.project_id,
                    scan_run_id=scan_run.id,
                    scan_response=scan_response,
                    scan_ts=scan_ts,
                    is_complete_scan=is_complete_scan,
                )

            if attack_path_response is not None:
                _persist_attack_paths(
                    session=session,
                    project_id=snapshot.project_id,
                    scan_run_id=scan_run.id,
                    attack_path_response=attack_path_response,
                    scan_ts=scan_ts,
                )

            return scan_run.id


def persist_attack_paths_for_cached_snapshot(
    settings: Settings,
    snapshot: SecurityCollectionSnapshot,
    attack_path_response: AttackPathResponse,
) -> Optional[str]:
    """Attach attack paths to an existing security_snapshot scan run if not yet stored."""
    if not is_database_configured(settings):
        return None
    scan_ts = snapshot.collection_timestamp
    if scan_ts.tzinfo is None:
        scan_ts = scan_ts.replace(tzinfo=timezone.utc)

    with _get_project_lock(snapshot.project_id):
        with database_session(settings) as session:
            existing_run = session.scalar(
                select(ScanRun)
                .where(
                    ScanRun.project_id == snapshot.project_id,
                    ScanRun.scan_type == "security_snapshot",
                    ScanRun.status == "succeeded",
                )
                .order_by(desc(ScanRun.completed_at))
                .limit(1)
            )
            if existing_run is None:
                return None

            existing_paths = session.scalar(
                select(AttackPathRecord.id)
                .where(AttackPathRecord.scan_run_id == existing_run.id)
                .limit(1)
            )
            if existing_paths is not None:
                return existing_run.id

            _persist_attack_paths(
                session=session,
                project_id=snapshot.project_id,
                scan_run_id=existing_run.id,
                attack_path_response=attack_path_response,
                scan_ts=scan_ts,
            )
            return existing_run.id


def resource_match_keys(name: str) -> set[str]:
    """Generate canonical name keys so Audit Log resourceName matches Cloud Asset names."""
    cleaned = name.strip().rstrip("/")
    keys = {cleaned}
    if "googleapis.com/" in cleaned:
        suffix = cleaned.split("googleapis.com/", 1)[1].lstrip("/")
        keys.add(suffix)
        if cleaned.startswith("//storage.googleapis.com/"):
            keys.add(f"projects/_/buckets/{suffix}")
            keys.add(f"buckets/{suffix}")
    if cleaned.startswith("projects/_/buckets/"):
        bkt = cleaned.split("projects/_/buckets/", 1)[1]
        keys.add(f"//storage.googleapis.com/{bkt}")
        keys.add(f"buckets/{bkt}")
    elif cleaned.startswith("buckets/"):
        bkt = cleaned.split("buckets/", 1)[1]
        keys.add(f"//storage.googleapis.com/{bkt}")
        keys.add(f"projects/_/buckets/{bkt}")
    return {k for k in keys if k}


def _find_matching_actor_email(
    session: Session,
    project_id: str,
    resource_name: str,
    event_ts: datetime,
) -> Optional[str]:
    """Find a recent AuditActorCorrelation matching resource and timestamp window."""
    window_start = event_ts - timedelta(seconds=180)
    window_end = event_ts + timedelta(seconds=180)
    target_keys = resource_match_keys(resource_name)

    candidates = list(
        session.scalars(
            select(AuditActorCorrelation)
            .where(
                AuditActorCorrelation.project_id == project_id,
                AuditActorCorrelation.audit_timestamp >= window_start,
                AuditActorCorrelation.audit_timestamp <= window_end,
            )
            .order_by(desc(AuditActorCorrelation.audit_timestamp))
            .limit(25)
        ).all()
    )
    for row in candidates:
        if row.actor_email and (resource_match_keys(row.resource_name) & target_keys):
            return row.actor_email
    return None


def _sync_single_resource_findings(
    session: Session,
    project_id: str,
    scan_run_id: str,
    resource_name: str,
    asset_type: str,
    state_payload: Optional[Dict[str, Any]],
    scan_ts: datetime,
    deleted: bool,
) -> None:
    """Update security_findings rows scoped only to the single changed resource."""
    existing_rows = list(
        session.scalars(
            select(SecurityFindingRecord)
            .where(
                SecurityFindingRecord.project_id == project_id,
                SecurityFindingRecord.affected_resource == resource_name,
            )
            .with_for_update()
        ).all()
    )
    by_rule: Dict[str, SecurityFindingRecord] = {row.rule_id: row for row in existing_rows}

    if deleted or state_payload is None:
        for row in existing_rows:
            if row.status != "RESOLVED":
                row.status = "RESOLVED"
                row.resolved_at = scan_ts
                row.last_scan_run_id = scan_run_id
        return

    detailed = DetailedAssetResource(
        name=resource_name,
        display_name=state_payload.get("display_name"),
        asset_type=asset_type,
        location=state_payload.get("location"),
        state=state_payload.get("state"),
        project=state_payload.get("project") or f"projects/{project_id}",
        labels=dict(state_payload.get("labels") or {}),
        network_tags=list(state_payload.get("network_tags") or []),
        attributes=dict(state_payload.get("attributes") or {}),
    )
    raw_bindings = list(state_payload.get("iam_bindings") or [])
    policies: List[IamPolicyRecord] = []
    if raw_bindings:
        bindings = [
            IamBindingRecord(role=str(b["role"]), members=[str(m) for m in b.get("members", [])])
            for b in raw_bindings
            if isinstance(b, dict) and b.get("role")
        ]
        if bindings:
            policies.append(
                IamPolicyRecord(
                    resource=resource_name,
                    asset_type=asset_type,
                    project=f"projects/{project_id}",
                    bindings=bindings,
                )
            )

    eval_snapshot = SecurityCollectionSnapshot(
        project_id=project_id,
        mode="real",
        collection_timestamp=scan_ts,
        resources=[detailed],
        iam_policies=policies,
        permission_gaps=[],
    )
    scan = evaluate_security_snapshot(eval_snapshot)
    active_rules: set[str] = set()
    for finding in scan.findings:
        if finding.affected_resource != resource_name:
            continue
        active_rules.add(finding.rule_id)
        sanitized_ev = sanitize_snapshot_data(finding.evidence)
        rec = by_rule.get(finding.rule_id)
        if rec is None:
            session.add(
                SecurityFindingRecord(
                    project_id=project_id,
                    rule_id=finding.rule_id,
                    title=finding.title,
                    category=finding.category,
                    severity=finding.severity.value,
                    status="OPEN",
                    finding_status=finding.status.value,
                    risk_classification=finding.risk_classification,
                    affected_resource=finding.affected_resource,
                    asset_type=finding.asset_type,
                    evidence=sanitized_ev,
                    explanation=finding.explanation,
                    remediation=finding.remediation,
                    first_detected_at=scan_ts,
                    last_seen_at=scan_ts,
                    resolved_at=None,
                    first_scan_run_id=scan_run_id,
                    last_scan_run_id=scan_run_id,
                )
            )
        else:
            rec.title = finding.title
            rec.category = finding.category
            rec.severity = finding.severity.value
            rec.status = "OPEN"
            rec.finding_status = finding.status.value
            rec.risk_classification = finding.risk_classification
            rec.asset_type = finding.asset_type
            rec.evidence = sanitized_ev
            rec.explanation = finding.explanation
            rec.remediation = finding.remediation
            rec.last_seen_at = scan_ts
            rec.resolved_at = None
            rec.last_scan_run_id = scan_run_id

    for rule_id, rec in by_rule.items():
        if rule_id not in active_rules and rec.status != "RESOLVED":
            rec.status = "RESOLVED"
            rec.resolved_at = scan_ts
            rec.last_scan_run_id = scan_run_id


def apply_single_resource_event_in_session(
    session: Session,
    project_id: str,
    resource_name: str,
    display_name: Optional[str],
    asset_type: str,
    location: Optional[str],
    state: Optional[str],
    labels: Dict[str, str],
    network_tags: List[str],
    attributes: Dict[str, Any],
    iam_bindings: List[Dict[str, Any]],
    has_resource_payload: bool,
    has_iam_policy_payload: bool,
    deleted: bool,
    event_ts: datetime,
    scan_mode: str = "real",
    event_source: str = "ASSET_RESOURCE_FEED",
) -> Tuple[str, Optional[str]]:
    """Apply a single Cloud Asset Feed event to PostgreSQL with ordering and diff checks."""
    if event_ts.tzinfo is None:
        event_ts = event_ts.replace(tzinfo=timezone.utc)
    now_ts = datetime.now(timezone.utc)

    existing = session.scalar(
        select(CloudResource)
        .where(
            CloudResource.project_id == project_id,
            CloudResource.resource_name == resource_name,
        )
        .with_for_update()
    )

    latest_snap = (
        _latest_snapshot_for_resource(session, existing.id)
        if existing is not None
        else None
    )

    # Guard against delayed out-of-order events arriving after a newer snapshot.
    if latest_snap is not None and event_ts < latest_snap.captured_at:
        return "IGNORED_STALE", None

    if deleted:
        if existing is None or existing.is_deleted:
            return "NO_CHANGE", None

        scan_run = ScanRun(
            project_id=project_id,
            scan_type="realtime_event",
            scan_mode=scan_mode,
            status="succeeded",
            resource_count=1,
            started_at=event_ts,
            completed_at=now_ts,
        )
        session.add(scan_run)
        session.flush()

        before_state = _state_from_db_records(existing, latest_snap)
        existing.is_deleted = True
        actor_email = _find_matching_actor_email(session, project_id, resource_name, event_ts)
        change_ev = _create_change_event_record(
            session=session,
            project_id=project_id,
            resource=existing,
            scan_run_id=scan_run.id,
            action="DELETED",
            before_state=before_state,
            after_state=None,
            event_ts=event_ts,
            actor_email=actor_email,
            event_source=event_source,
        )
        _sync_single_resource_findings(
            session=session,
            project_id=project_id,
            scan_run_id=scan_run.id,
            resource_name=resource_name,
            asset_type=existing.asset_type,
            state_payload=None,
            scan_ts=event_ts,
            deleted=True,
        )
        session.flush()
        return "PROCESSED", change_ev.id

    # Carry forward attributes or IAM bindings from prior snapshot depending on feed contentType.
    prev_attrs = (
        dict(latest_snap.attributes)
        if latest_snap and isinstance(latest_snap.attributes, dict)
        else {}
    )
    prev_bindings = (
        list(latest_snap.iam_bindings)
        if latest_snap and isinstance(latest_snap.iam_bindings, list)
        else []
    )
    eff_attrs = sanitize_snapshot_data(attributes) if has_resource_payload else prev_attrs
    eff_bindings = (
        normalize_iam_bindings_for_storage(iam_bindings)
        if has_iam_policy_payload
        else prev_bindings
    )
    eff_display_name = (
        display_name
        if (has_resource_payload and display_name is not None)
        else (existing.display_name if existing else display_name)
    )
    eff_location = (
        location
        if (has_resource_payload and location is not None)
        else (existing.location if existing else location)
    )
    eff_state = (
        state
        if (has_resource_payload and state is not None)
        else (existing.state if existing else state)
    )

    metadata = {
        "display_name": eff_display_name,
        "asset_type": asset_type,
        "location": eff_location,
        "state": eff_state,
        "labels": dict(labels or {}),
        "network_tags": sorted(str(t) for t in (network_tags or [])),
    }
    new_hash = compute_config_hash(metadata, eff_attrs, eff_bindings)
    after_state = _build_state_payload(
        resource_name=resource_name,
        display_name=eff_display_name,
        asset_type=asset_type,
        location=eff_location,
        state=eff_state,
        project=f"projects/{project_id}",
        labels=labels,
        network_tags=network_tags,
        attributes=eff_attrs,
        iam_bindings=eff_bindings,
    )

    if existing is not None and latest_snap is not None and latest_snap.config_hash == new_hash and not existing.is_deleted:
        existing.last_seen_at = event_ts
        return "NO_CHANGE", None

    scan_run = ScanRun(
        project_id=project_id,
        scan_type="realtime_event",
        scan_mode=scan_mode,
        status="succeeded",
        resource_count=1,
        started_at=event_ts,
        completed_at=now_ts,
    )
    session.add(scan_run)
    session.flush()

    actor_email = _find_matching_actor_email(session, project_id, resource_name, event_ts)

    if existing is None:
        resource = CloudResource(
            project_id=project_id,
            resource_name=resource_name,
            display_name=eff_display_name,
            asset_type=asset_type,
            location=eff_location,
            state=eff_state,
            first_seen_at=event_ts,
            last_seen_at=event_ts,
            is_deleted=False,
        )
        session.add(resource)
        session.flush()

        session.add(
            ResourceSnapshot(
                resource_id=resource.id,
                scan_run_id=scan_run.id,
                attributes=eff_attrs,
                iam_bindings=eff_bindings,
                config_hash=new_hash,
                captured_at=event_ts,
            )
        )
        change_ev = _create_change_event_record(
            session=session,
            project_id=project_id,
            resource=resource,
            scan_run_id=scan_run.id,
            action="CREATED",
            before_state=None,
            after_state=after_state,
            event_ts=event_ts,
            actor_email=actor_email,
            event_source=event_source,
        )
        _sync_single_resource_findings(
            session=session,
            project_id=project_id,
            scan_run_id=scan_run.id,
            resource_name=resource_name,
            asset_type=asset_type,
            state_payload=after_state,
            scan_ts=event_ts,
            deleted=False,
        )
        session.flush()
        return "PROCESSED", change_ev.id

    was_deleted = existing.is_deleted
    before_state = _state_from_db_records(existing, latest_snap)

    existing.display_name = eff_display_name
    existing.asset_type = asset_type
    existing.location = eff_location
    existing.state = eff_state
    existing.last_seen_at = event_ts
    existing.is_deleted = False

    session.add(
        ResourceSnapshot(
            resource_id=existing.id,
            scan_run_id=scan_run.id,
            attributes=eff_attrs,
            iam_bindings=eff_bindings,
            config_hash=new_hash,
            captured_at=event_ts,
        )
    )
    change_ev = _create_change_event_record(
        session=session,
        project_id=project_id,
        resource=existing,
        scan_run_id=scan_run.id,
        action="CREATED" if was_deleted else "MODIFIED",
        before_state=None if was_deleted else before_state,
        after_state=after_state,
        event_ts=event_ts,
        actor_email=actor_email,
        event_source=event_source,
    )
    _sync_single_resource_findings(
        session=session,
        project_id=project_id,
        scan_run_id=scan_run.id,
        resource_name=resource_name,
        asset_type=asset_type,
        state_payload=after_state,
        scan_ts=event_ts,
        deleted=False,
    )
    session.flush()
    return "PROCESSED", change_ev.id


def backfill_actor_for_audit_event(
    session: Session,
    project_id: str,
    resource_name: str,
    actor_email: Optional[str],
    audit_ts: datetime,
) -> Optional[str]:
    """Attach delayed Audit Log actor_email to a matching recent ChangeEvent if unattributed."""
    if not actor_email:
        return None
    if audit_ts.tzinfo is None:
        audit_ts = audit_ts.replace(tzinfo=timezone.utc)

    window_start = audit_ts - timedelta(seconds=180)
    window_end = audit_ts + timedelta(seconds=180)
    target_keys = resource_match_keys(resource_name)

    rows = session.execute(
        select(ChangeEvent, CloudResource)
        .join(CloudResource, ChangeEvent.resource_id == CloudResource.id)
        .where(
            ChangeEvent.project_id == project_id,
            ChangeEvent.actor_email.is_(None),
            ChangeEvent.event_timestamp >= window_start,
            ChangeEvent.event_timestamp <= window_end,
        )
        .order_by(desc(ChangeEvent.event_timestamp))
        .limit(25)
    ).all()

    for event, resource in rows:
        if resource_match_keys(resource.resource_name) & target_keys:
            event.actor_email = actor_email
            session.flush()
            return event.id
    return None
