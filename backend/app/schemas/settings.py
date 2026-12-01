"""Pydantic schemas for Phase 6B Settings & Security Policy Configuration Centre."""

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, Field, model_validator


class SecurityPolicySettings(BaseModel):
    """Configurable security policy gate thresholds supported by Phase 5."""

    policy_block_on_new_critical_finding: bool = Field(
        default=True,
        description="Block deployments that introduce confirmed CRITICAL findings.",
    )
    policy_block_on_risk_delta: int = Field(
        default=30,
        ge=1,
        le=200,
        description="Block deployments when net risk index increases by at least this delta (1-200).",
    )
    policy_block_on_confirmed_path_score: int = Field(
        default=80,
        ge=1,
        le=100,
        description="Block deployments introducing/worsening a CONFIRMED attack path at or above this score (1-100).",
    )
    policy_warn_on_noncritical_finding: bool = Field(
        default=True,
        description="Warn when deployments introduce confirmed HIGH or MEDIUM findings.",
    )
    policy_warn_on_incomplete_data: bool = Field(
        default=True,
        description="Warn when security-relevant fields are unknown or telemetry is incomplete.",
    )
    policy_warn_min_path_score: int = Field(
        default=40,
        ge=0,
        le=100,
        description="Warn on CONFIRMED attack paths at or above this score (0-100, <= block score).",
    )

    @model_validator(mode="after")
    def validate_threshold_ordering(self) -> "SecurityPolicySettings":
        if self.policy_warn_min_path_score > self.policy_block_on_confirmed_path_score:
            raise ValueError(
                "policy_warn_min_path_score cannot exceed policy_block_on_confirmed_path_score."
            )
        return self


class SecurityPoliciesUpdateResponse(BaseModel):
    """Response returned after saving or resetting security policy settings."""

    message: str
    is_modified_from_defaults: bool
    persistence_mode: str
    persistence_note: str
    security_policies: SecurityPolicySettings
    default_security_policies: SecurityPolicySettings


class CloudProviderConfigInfo(BaseModel):
    """Read-only summary of GCP connection and inventory settings (never contains secrets)."""

    cloud_provider: str = "Google Cloud Platform"
    gcp_project_id: Optional[str] = None
    connection_status: str
    authentication_method: str
    inventory_mode: str
    backend_service: str
    last_successful_inventory_scan: Optional[datetime] = None
    status_detail: str


class ConnectionTestResponse(BaseModel):
    """Result of POST /api/v1/settings/test-connection."""

    connection_status: str
    cloud_provider: str = "Google Cloud Platform"
    gcp_project_id: Optional[str] = None
    inventory_mode: str
    authentication_method: str
    checked_at: datetime
    resource_count_observed: Optional[int] = None
    message: str
    error_code: Optional[str] = None


class RiskAnalysisInfo(BaseModel):
    """Read-only documentation of the active Phase 3-5 risk-scoring behavior."""

    editable: bool = False
    risk_index_formula: str
    finding_severity_weights: Dict[str, int]
    attack_path_score_components: Dict[str, str]
    severity_definitions: Dict[str, str]
    unknown_terraform_handling: str
    insufficient_evidence_handling: str


class ScanOperationStatus(BaseModel):
    """Status and endpoint metadata for a supported CloudChangeGuard scan operation."""

    operation_id: str
    name: str
    endpoint: str
    method: str
    availability: str
    supports_manual_refresh: bool
    last_successful_execution: Optional[datetime] = None
    current_status: str
    detail: Optional[str] = None


class IntegrationReadinessItem(BaseModel):
    """Honest integration readiness status backed by verifiable local evidence."""

    integration_id: str
    name: str
    status: str
    ready: bool
    detail: str
    evidence: Dict[str, str] = Field(default_factory=dict)


class SettingsOverviewResponse(BaseModel):
    """Full response model for GET /api/v1/settings."""

    cloud_provider: CloudProviderConfigInfo
    security_policies: SecurityPolicySettings
    default_security_policies: SecurityPolicySettings
    is_modified_from_defaults: bool
    persistence_mode: str
    persistence_note: str
    risk_analysis: RiskAnalysisInfo
    scan_operations: List[ScanOperationStatus]
    integrations: List[IntegrationReadinessItem]
