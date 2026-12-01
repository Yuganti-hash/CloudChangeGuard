"""Settings & Security Policy Configuration API routes for v1."""

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.schemas.settings import (
    ConnectionTestResponse,
    SecurityPoliciesUpdateResponse,
    SecurityPolicySettings,
    SettingsOverviewResponse,
)
from app.services.settings_service import (
    get_settings_overview,
    reset_runtime_security_policies,
    test_gcp_connection,
    update_runtime_security_policies,
)

router = APIRouter(prefix="/settings", tags=["Settings"])


@router.get(
    "",
    response_model=SettingsOverviewResponse,
    summary="Retrieve current cloud, policy, risk, scan, and integration settings",
)
def read_settings(
    settings: Settings = Depends(get_settings),
) -> SettingsOverviewResponse:
    """Return non-sensitive settings overview and active security policy thresholds."""
    return get_settings_overview(base_settings=settings)


@router.put(
    "/security-policies",
    response_model=SecurityPoliciesUpdateResponse,
    summary="Update runtime security policy thresholds for subsequent change analyses",
)
def update_security_policies(
    payload: SecurityPolicySettings,
    settings: Settings = Depends(get_settings),
) -> SecurityPoliciesUpdateResponse:
    """Validate and store updated security policy thresholds in runtime memory."""
    return update_runtime_security_policies(
        base_settings=settings,
        new_policies=payload,
    )


@router.post(
    "/security-policies/reset",
    response_model=SecurityPoliciesUpdateResponse,
    summary="Restore security policy thresholds to configured defaults",
)
def reset_security_policies(
    settings: Settings = Depends(get_settings),
) -> SecurityPoliciesUpdateResponse:
    """Reset runtime security policy overrides back to default environment values."""
    return reset_runtime_security_policies(base_settings=settings)


@router.post(
    "/test-connection",
    response_model=ConnectionTestResponse,
    summary="Test read-only GCP Cloud Asset Inventory connectivity",
)
def run_connection_test(
    settings: Settings = Depends(get_settings),
) -> ConnectionTestResponse:
    """Execute a read-only connectivity check using configured ADC or mock mode."""
    return test_gcp_connection(settings=settings)
