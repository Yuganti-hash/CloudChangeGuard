"""Settings, runtime security-policy overrides, and connection verification service."""

from datetime import datetime, timezone
from pathlib import Path
import shutil
from threading import Lock
from typing import Dict, Optional

from app.core.config import Settings
from app.core.exceptions import GCPInventoryError
from app.db.models import PolicyConfiguration, ScanRun
from app.db.session import database_session, is_database_configured
from app.services.pubsub_consumer_service import get_pubsub_consumer_manager
from app.schemas.settings import (
    CloudProviderConfigInfo,
    ConnectionTestResponse,
    IntegrationReadinessItem,
    RiskAnalysisInfo,
    ScanOperationStatus,
    SecurityPoliciesUpdateResponse,
    SecurityPolicySettings,
    SettingsOverviewResponse,
)
from app.services.gcp_inventory_service import collect_project_inventory

_STATE_LOCK = Lock()
_RUNTIME_POLICY_OVERRIDES: Optional[SecurityPolicySettings] = None
_LAST_CONNECTION_CHECK: Optional[ConnectionTestResponse] = None
_SCAN_TRACKER: Dict[str, Dict[str, Optional[str]]] = {}

PERSISTENCE_NOTE = (
    "Security policy updates are stored in backend memory and apply immediately to all "
    "subsequent API Terraform change analyses in this running server process. They reset "
    "when the backend restarts, do not overwrite .env or credentials, and do not affect "
    "separate CLI process invocations unless configured via environment variables."
)


def clear_runtime_settings_state() -> None:
    """Reset runtime policy overrides, connection state, and scan history (for tests)."""
    global _RUNTIME_POLICY_OVERRIDES, _LAST_CONNECTION_CHECK
    with _STATE_LOCK:
        _RUNTIME_POLICY_OVERRIDES = None
        _LAST_CONNECTION_CHECK = None
        _SCAN_TRACKER.clear()


def record_scan_execution(
    operation_id: str,
    status: str,
    timestamp: Optional[datetime] = None,
    detail: Optional[str] = None,
) -> None:
    """Record actual execution status for a scan operation without fabricating runs."""
    ts = (timestamp or datetime.now(timezone.utc)).isoformat()
    with _STATE_LOCK:
        prev = _SCAN_TRACKER.get(operation_id, {})
        last_success = ts if status == "succeeded" else prev.get("last_successful_execution")
        _SCAN_TRACKER[operation_id] = {
            "last_successful_execution": last_success,
            "current_status": status,
            "detail": detail,
        }


def extract_default_policies(settings: Settings) -> SecurityPolicySettings:
    """Extract baseline SecurityPolicySettings from Settings/environment defaults."""
    return SecurityPolicySettings(
        policy_block_on_new_critical_finding=settings.policy_block_on_new_critical_finding,
        policy_block_on_risk_delta=settings.policy_block_on_risk_delta,
        policy_block_on_confirmed_path_score=settings.policy_block_min_new_confirmed_path_score,
        policy_warn_on_noncritical_finding=settings.policy_warn_on_noncritical_finding,
        policy_warn_on_incomplete_data=settings.policy_warn_on_incomplete_data,
        policy_warn_min_path_score=settings.policy_warn_min_path_score,
    )


def _load_db_policy_overrides(base_settings: Settings) -> Optional[SecurityPolicySettings]:
    if not is_database_configured(base_settings):
        return None
    from sqlalchemy import select

    with database_session(base_settings) as session:
        row = session.scalar(
            select(PolicyConfiguration).where(PolicyConfiguration.config_key == "default")
        )
        if row is None or not row.is_modified_from_defaults:
            return None
        return SecurityPolicySettings(
            policy_block_on_new_critical_finding=row.policy_block_on_new_critical_finding,
            policy_block_on_risk_delta=row.policy_block_on_risk_delta,
            policy_block_on_confirmed_path_score=row.policy_block_on_confirmed_path_score,
            policy_warn_on_noncritical_finding=row.policy_warn_on_noncritical_finding,
            policy_warn_on_incomplete_data=row.policy_warn_on_incomplete_data,
            policy_warn_min_path_score=row.policy_warn_min_path_score,
        )


def _save_db_policy_configuration(
    base_settings: Settings,
    policies: SecurityPolicySettings,
    modified: bool,
) -> None:
    if not is_database_configured(base_settings):
        return
    from sqlalchemy import select

    now = datetime.now(timezone.utc)
    with database_session(base_settings) as session:
        row = session.scalar(
            select(PolicyConfiguration).where(PolicyConfiguration.config_key == "default")
        )
        if row is None:
            row = PolicyConfiguration(config_key="default", updated_at=now)
            session.add(row)
        row.policy_block_on_new_critical_finding = policies.policy_block_on_new_critical_finding
        row.policy_block_on_risk_delta = policies.policy_block_on_risk_delta
        row.policy_block_on_confirmed_path_score = policies.policy_block_on_confirmed_path_score
        row.policy_warn_on_noncritical_finding = policies.policy_warn_on_noncritical_finding
        row.policy_warn_on_incomplete_data = policies.policy_warn_on_incomplete_data
        row.policy_warn_min_path_score = policies.policy_warn_min_path_score
        row.is_modified_from_defaults = modified
        row.updated_at = now


def _hydrate_tracker_from_db(
    base_settings: Settings,
    tracker: Dict[str, Dict[str, Optional[str]]],
) -> None:
    if not is_database_configured(base_settings):
        return
    from sqlalchemy import desc, select

    mapping = {
        "gcp_inventory": ("inventory", "security_snapshot"),
        "security_findings": ("security_snapshot",),
        "attack_paths": ("security_snapshot",),
    }
    project_id = base_settings.gcp_project_id.strip() or None
    with database_session(base_settings) as session:
        for op_id, scan_types in mapping.items():
            if op_id in tracker and tracker[op_id].get("last_successful_execution"):
                continue
            stmt = select(ScanRun).where(ScanRun.scan_type.in_(scan_types))
            if project_id:
                stmt = stmt.where(ScanRun.project_id == project_id)
            latest_any = session.scalar(stmt.order_by(desc(ScanRun.started_at)).limit(1))
            if latest_any is None:
                continue
            succ_stmt = select(ScanRun).where(
                ScanRun.scan_type.in_(scan_types),
                ScanRun.status == "succeeded",
            )
            if project_id:
                succ_stmt = succ_stmt.where(ScanRun.project_id == project_id)
            latest_succ = session.scalar(succ_stmt.order_by(desc(ScanRun.started_at)).limit(1))
            last_ts = (
                (latest_succ.completed_at or latest_succ.started_at).isoformat()
                if latest_succ is not None
                else None
            )
            tracker[op_id] = {
                "last_successful_execution": last_ts,
                "current_status": latest_any.status,
                "detail": latest_any.error_message
                or f"{latest_any.resource_count} resource(s) recorded in PostgreSQL",
            }


def get_effective_settings(base_settings: Settings) -> Settings:
    """Return Settings merged with persisted PostgreSQL or in-memory runtime policy overrides."""
    db_overrides = _load_db_policy_overrides(base_settings)
    with _STATE_LOCK:
        overrides = db_overrides if db_overrides is not None else _RUNTIME_POLICY_OVERRIDES

    if overrides is None:
        return base_settings

    return base_settings.model_copy(
        update={
            "policy_block_on_new_critical_finding": overrides.policy_block_on_new_critical_finding,
            "policy_block_on_risk_delta": overrides.policy_block_on_risk_delta,
            "policy_block_min_new_confirmed_path_score": overrides.policy_block_on_confirmed_path_score,
            "policy_warn_on_noncritical_finding": overrides.policy_warn_on_noncritical_finding,
            "policy_warn_on_incomplete_data": overrides.policy_warn_on_incomplete_data,
            "policy_warn_min_path_score": overrides.policy_warn_min_path_score,
        }
    )


def update_runtime_security_policies(
    base_settings: Settings,
    new_policies: SecurityPolicySettings,
) -> SecurityPoliciesUpdateResponse:
    """Validate and save security policy thresholds (PostgreSQL when configured, else runtime memory)."""
    global _RUNTIME_POLICY_OVERRIDES
    defaults = extract_default_policies(base_settings)
    db_active = is_database_configured(base_settings)
    with _STATE_LOCK:
        if new_policies == defaults:
            _RUNTIME_POLICY_OVERRIDES = None
            modified = False
        else:
            _RUNTIME_POLICY_OVERRIDES = new_policies
            modified = True

    _save_db_policy_configuration(base_settings, new_policies, modified)

    return SecurityPoliciesUpdateResponse(
        message="Security policy thresholds updated for subsequent API change analyses.",
        is_modified_from_defaults=modified,
        persistence_mode="postgresql" if db_active else "in_memory_runtime",
        persistence_note=(
            "Security policy overrides are persisted in PostgreSQL (policy_configurations) and apply across backend restarts."
            if db_active
            else PERSISTENCE_NOTE
        ),
        security_policies=new_policies,
        default_security_policies=defaults,
    )


def reset_runtime_security_policies(
    base_settings: Settings,
) -> SecurityPoliciesUpdateResponse:
    """Restore default security policy thresholds from environment configuration."""
    global _RUNTIME_POLICY_OVERRIDES
    defaults = extract_default_policies(base_settings)
    db_active = is_database_configured(base_settings)
    with _STATE_LOCK:
        _RUNTIME_POLICY_OVERRIDES = None

    _save_db_policy_configuration(base_settings, defaults, False)

    return SecurityPoliciesUpdateResponse(
        message="Security policy thresholds restored to configured defaults.",
        is_modified_from_defaults=False,
        persistence_mode="postgresql" if db_active else "in_memory_runtime",
        persistence_note=(
            "Security policy thresholds restored to defaults and saved in PostgreSQL (policy_configurations)."
            if db_active
            else PERSISTENCE_NOTE
        ),
        security_policies=defaults,
        default_security_policies=defaults,
    )


def test_gcp_connection(settings: Settings) -> ConnectionTestResponse:
    """Verify read-only GCP inventory connectivity and distinguish failure types."""
    global _LAST_CONNECTION_CHECK
    mode = settings.gcp_inventory_mode.strip().lower()
    project_id = settings.gcp_project_id.strip() or None
    auth_method = (
        "Windows Application Default Credentials (ADC)"
        if mode == "real"
        else "Explicit Mock Mode (Offline)"
    )
    checked_at = datetime.now(timezone.utc)

    try:
        inventory = collect_project_inventory(settings=settings, refresh=True)
        record_scan_execution(
            "gcp_inventory",
            status="succeeded",
            timestamp=inventory.collection_timestamp,
            detail=f"Collected {inventory.total_resource_count} resource(s)",
        )
        result = ConnectionTestResponse(
            connection_status="connected" if mode == "real" else "mock_mode",
            gcp_project_id=inventory.project_id,
            inventory_mode=inventory.mode,
            authentication_method=auth_method,
            checked_at=checked_at,
            resource_count_observed=inventory.total_resource_count,
            message=(
                f"Connected to GCP Cloud Asset Inventory for '{inventory.project_id}' "
                f"({inventory.total_resource_count} resource(s) observed)."
                if mode == "real"
                else f"Mock mode active for '{inventory.project_id}' (real GCP not queried)."
            ),
            error_code=None,
        )
    except GCPInventoryError as exc:
        record_scan_execution(
            "gcp_inventory",
            status="failed",
            timestamp=checked_at,
            detail=exc.detail,
        )
        if exc.error_code == "gcp_permission_denied":
            conn_status = "permission_error"
        else:
            conn_status = "disconnected"
        result = ConnectionTestResponse(
            connection_status=conn_status,
            gcp_project_id=project_id,
            inventory_mode=mode,
            authentication_method=auth_method,
            checked_at=checked_at,
            resource_count_observed=None,
            message=exc.detail,
            error_code=exc.error_code,
        )

    with _STATE_LOCK:
        _LAST_CONNECTION_CHECK = result
    return result


def _build_risk_analysis_info() -> RiskAnalysisInfo:
    return RiskAnalysisInfo(
        editable=False,
        risk_index_formula=(
            "Sum of confirmed finding severity weights + round(0.5 * attack_path.risk_score) "
            "for CONFIRMED and POTENTIAL attack paths."
        ),
        finding_severity_weights={
            "CRITICAL": 25,
            "HIGH": 15,
            "MEDIUM": 8,
            "LOW": 3,
            "INFO": 0,
        },
        attack_path_score_components={
            "exposure": "0-30 (public internet / external access / principal compromise)",
            "privilege": "0-30 (primitive roles / admin roles / scoped permissions)",
            "reachability": "0-20 (hop count and directness)",
            "impact": "0-20 (project-wide vs storage/compute vs single resource)",
            "total": "0-100 (capped sum; None for INCOMPLETE paths)",
        },
        severity_definitions={
            "CRITICAL": "Score 80-100 or direct unauthenticated/public exposure (e.g., allUsers IAM, 0.0.0.0/0 SSH/RDP).",
            "HIGH": "Score 60-79 or compound exposure/privilege risk (e.g., public VM + broad scope, project owner path).",
            "MEDIUM": "Score 35-59 or hygiene/hardening gaps (e.g., primitive IAM role, user-managed SA key, bucket hardening).",
            "LOW": "Score 1-34 or architectural hygiene observations (e.g., default VPC network present).",
            "INFO": "Score 0 or INSUFFICIENT_DATA / INCOMPLETE checks lacking required verification evidence.",
        },
        unknown_terraform_handling=(
            "Attributes flagged in Terraform 'after_unknown' omit speculative values during plan mapping, "
            "triggering INSUFFICIENT_DATA findings, INCOMPLETE paths, and WARN policy alerts."
        ),
        insufficient_evidence_handling=(
            "Missing Cloud Asset Inventory attributes or read-only IAM permission gaps produce "
            "INSUFFICIENT_DATA findings or INCOMPLETE attack paths rather than fabricated vulnerabilities."
        ),
    )


def _build_scan_operations(tracker: Dict[str, Dict[str, Optional[str]]]) -> list[ScanOperationStatus]:
    definitions = [
        ("gcp_inventory", "GCP Inventory Scan", "/api/v1/inventory", "GET", True),
        ("security_findings", "Security Findings Scan", "/api/v1/security/findings", "GET", True),
        ("attack_paths", "Attack-Path Analysis", "/api/v1/security/attack-paths", "GET", True),
        ("change_analysis", "Terraform Plan Analysis", "/api/v1/changes/analyze", "POST", False),
    ]
    items: list[ScanOperationStatus] = []
    for op_id, name, endpoint, method, supports_refresh in definitions:
        rec = tracker.get(op_id, {})
        last_ts_raw = rec.get("last_successful_execution")
        last_ts = datetime.fromisoformat(last_ts_raw) if last_ts_raw else None
        items.append(
            ScanOperationStatus(
                operation_id=op_id,
                name=name,
                endpoint=endpoint,
                method=method,
                availability="available",
                supports_manual_refresh=supports_refresh,
                last_successful_execution=last_ts,
                current_status=rec.get("current_status") or "never_run",
                detail=rec.get("detail"),
            )
        )
    return items


def _build_integration_readiness(
    settings: Settings,
    last_conn: Optional[ConnectionTestResponse],
    inv_tracker: Dict[str, Optional[str]],
) -> list[IntegrationReadinessItem]:
    mode = settings.gcp_inventory_mode.strip().lower()
    project_id = settings.gcp_project_id.strip()

    if last_conn is not None:
        gcp_status = last_conn.connection_status
        gcp_ready = gcp_status == "connected"
        gcp_detail = last_conn.message
    elif inv_tracker.get("current_status") == "succeeded":
        gcp_status = "connected" if mode == "real" else "mock_mode"
        gcp_ready = mode == "real"
        gcp_detail = inv_tracker.get("detail") or "Inventory scan succeeded."
    elif inv_tracker.get("current_status") == "failed":
        gcp_status = "error"
        gcp_ready = False
        gcp_detail = inv_tracker.get("detail") or "Last inventory scan failed."
    else:
        gcp_status = "configured_untested" if (mode == "real" and project_id) else "not_configured"
        gcp_ready = False
        gcp_detail = (
            "GCP project and ADC mode configured; run Test Connection to verify live access."
            if mode == "real" and project_id
            else "GCP real mode not active or GCP_PROJECT_ID unset."
        )

    terraform_path = shutil.which("terraform")
    workflow_path = Path(__file__).resolve().parents[3] / ".github" / "workflows" / "terraform-security-gate.yml"
    workflow_exists = workflow_path.is_file()

    return [
        IntegrationReadinessItem(
            integration_id="gcp",
            name="Google Cloud Platform",
            status=gcp_status,
            ready=gcp_ready,
            detail=gcp_detail,
            evidence={
                "project_id": project_id or "unset",
                "inventory_mode": mode,
                "auth_method": "ADC" if mode == "real" else "mock",
            },
        ),
        IntegrationReadinessItem(
            integration_id="terraform",
            name="Terraform",
            status="plan_json_ready" if not terraform_path else "cli_and_plan_json_ready",
            ready=True,
            detail=(
                f"Terraform CLI detected at {terraform_path}; plan JSON ingestion active."
                if terraform_path
                else "Terraform plan JSON ingestion is active; Terraform CLI binary is not on backend PATH."
            ),
            evidence={
                "cli_detected": "yes" if terraform_path else "no",
                "plan_parser": "POST /api/v1/changes/analyze",
            },
        ),
        IntegrationReadinessItem(
            integration_id="github_actions",
            name="GitHub Actions",
            status="workflow_defined_locally" if workflow_exists else "not_configured",
            ready=False,
            detail=(
                "Workflow file .github/workflows/terraform-security-gate.yml exists locally, "
                "but remote execution in a GitHub repository has not been verified from this backend."
                if workflow_exists
                else "No GitHub Actions workflow file found locally."
            ),
            evidence={
                "workflow_file_present": "yes" if workflow_exists else "no",
                "remote_run_verified": "no",
            },
        ),
        IntegrationReadinessItem(
            integration_id="backend_api",
            name="Backend API",
            status="connected",
            ready=True,
            detail=f"{settings.service_name} v{settings.app_version} is running locally.",
            evidence={
                "api_prefix": settings.api_v1_prefix,
                "environment": settings.app_env,
            },
        ),
        _build_pubsub_integration_item(settings),
    ]


def _build_pubsub_integration_item(settings: Settings) -> IntegrationReadinessItem:
    consumer_status = get_pubsub_consumer_manager().get_status(settings)
    if not consumer_status.enabled:
        status = "disabled"
        ready = False
        detail = "Pub/Sub pull consumer is disabled (PUBSUB_ENABLED=false)."
    elif consumer_status.last_error:
        status = "error"
        ready = False
        detail = consumer_status.last_error
    elif consumer_status.running:
        status = "running"
        ready = True
        detail = f"Streaming pull consumer active on {consumer_status.subscription}."
    else:
        status = "configured_idle"
        ready = False
        detail = f"PUBSUB_ENABLED=true; consumer waiting to start on {consumer_status.subscription}."

    return IntegrationReadinessItem(
        integration_id="pubsub_events",
        name="GCP Pub/Sub Event Monitor",
        status=status,
        ready=ready,
        detail=detail,
        evidence={
            "subscription": consumer_status.subscription,
            "messages_processed": str(consumer_status.messages_processed),
            "persisted_events": str(consumer_status.persisted_processed_events),
        },
    )


def get_settings_overview(base_settings: Settings) -> SettingsOverviewResponse:
    """Return full Settings & Security Policy Configuration Centre snapshot."""
    defaults = extract_default_policies(base_settings)
    db_active = is_database_configured(base_settings)
    db_overrides = _load_db_policy_overrides(base_settings)
    effective = get_effective_settings(base_settings)
    active_policies = extract_default_policies(effective)

    with _STATE_LOCK:
        modified = (
            db_overrides is not None
            if db_active
            else _RUNTIME_POLICY_OVERRIDES is not None
        )
        last_conn = _LAST_CONNECTION_CHECK
        tracker_copy = {k: dict(v) for k, v in _SCAN_TRACKER.items()}

    _hydrate_tracker_from_db(base_settings, tracker_copy)

    inv_rec = tracker_copy.get("gcp_inventory", {})
    last_inv_raw = inv_rec.get("last_successful_execution")
    last_inv_ts = datetime.fromisoformat(last_inv_raw) if last_inv_raw else None

    mode = base_settings.gcp_inventory_mode.strip().lower()
    project_id = base_settings.gcp_project_id.strip() or None
    auth_method = (
        "Windows Application Default Credentials (ADC)"
        if mode == "real"
        else "Explicit Mock Mode (Offline)"
    )

    if last_conn is not None:
        conn_status = last_conn.connection_status
        status_detail = last_conn.message
    elif inv_rec.get("current_status") == "succeeded":
        conn_status = "connected" if mode == "real" else "mock_mode"
        status_detail = inv_rec.get("detail") or "Latest inventory scan succeeded."
    elif inv_rec.get("current_status") == "failed":
        conn_status = "disconnected"
        status_detail = inv_rec.get("detail") or "Latest inventory scan failed."
    else:
        conn_status = "untested"
        status_detail = "Click Test Connection to verify live GCP Cloud Asset Inventory access."

    cloud_info = CloudProviderConfigInfo(
        gcp_project_id=project_id,
        connection_status=conn_status,
        authentication_method=auth_method,
        inventory_mode=mode,
        backend_service=base_settings.service_name,
        last_successful_inventory_scan=last_inv_ts,
        status_detail=status_detail,
    )

    return SettingsOverviewResponse(
        cloud_provider=cloud_info,
        security_policies=active_policies,
        default_security_policies=defaults,
        is_modified_from_defaults=modified,
        persistence_mode="postgresql" if db_active else "in_memory_runtime",
        persistence_note=(
            "Security policy overrides and scan history are persisted in PostgreSQL across backend restarts."
            if db_active
            else PERSISTENCE_NOTE
        ),
        risk_analysis=_build_risk_analysis_info(),
        scan_operations=_build_scan_operations(tracker_copy),
        integrations=_build_integration_readiness(base_settings, last_conn, inv_rec),
    )
