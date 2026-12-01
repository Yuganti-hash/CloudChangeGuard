"""Pydantic schemas for Phase 5 Predictive Change Analysis & Deployment Prevention."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.attack_path import AttackGraphPayload, AttackPath, ClassificationCounts
from app.schemas.security import SecurityFinding, SeverityCounts


class ChangeAction(str, Enum):
    """Normalized Terraform resource change action."""

    ADDED = "ADDED"
    MODIFIED = "MODIFIED"
    REPLACED = "REPLACED"
    DELETED = "DELETED"
    NO_OP = "NO_OP"


class BaselineMode(str, Enum):
    """Explicit baseline source for before/after comparison."""

    GCP = "gcp"
    PLAN_ONLY = "plan_only"


class PolicyDecisionLevel(str, Enum):
    """Deployment gate outcome."""

    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class ParsedResourceChange(BaseModel):
    """Normalized Terraform resource_changes item with redacted sensitive fields."""

    address: str
    resource_type: str
    name: str
    action: ChangeAction
    asset_type: Optional[str] = None
    resource_id: Optional[str] = None
    before: Optional[Dict[str, Any]] = None
    after: Optional[Dict[str, Any]] = None
    unknown_fields: List[str] = Field(default_factory=list)
    sensitive_fields: List[str] = Field(default_factory=list)


class FindingDiff(BaseModel):
    """Comparison of Phase 3 security findings before and after the plan."""

    introduced: List[SecurityFinding] = Field(default_factory=list)
    resolved: List[SecurityFinding] = Field(default_factory=list)
    persisting: List[SecurityFinding] = Field(default_factory=list)
    new_insufficient_data: List[SecurityFinding] = Field(default_factory=list)


class AttackPathDiff(BaseModel):
    """Comparison of Phase 4 NetworkX attack paths before and after the plan."""

    new_paths: List[AttackPath] = Field(default_factory=list)
    worsened_paths: List[AttackPath] = Field(default_factory=list)
    resolved_paths: List[AttackPath] = Field(default_factory=list)
    unchanged_paths: List[AttackPath] = Field(default_factory=list)


class RiskDriver(BaseModel):
    """Explains an exact change that increased or decreased overall risk."""

    source_address: str
    action: ChangeAction
    category: str
    impact_delta: int
    reason: str
    reference_id: Optional[str] = None


class RiskComparison(BaseModel):
    """Reproducible before/after risk score comparison."""

    before_peak_path_score: Optional[int] = None
    after_peak_path_score: Optional[int] = None
    before_risk_index: int
    after_risk_index: int
    risk_delta: int
    drivers: List[RiskDriver] = Field(default_factory=list)


class TriggeredPolicy(BaseModel):
    """Individual policy rule evaluation that contributed to the gate decision."""

    policy_id: str
    decision: PolicyDecisionLevel
    threshold: str
    observed_value: str
    reason: str
    evidence: Dict[str, Any] = Field(default_factory=dict)


class PolicyDecision(BaseModel):
    """Overall ALLOW / WARN / BLOCK gate result."""

    decision: PolicyDecisionLevel
    should_block: bool
    summary: str
    triggered_policies: List[TriggeredPolicy] = Field(default_factory=list)


class ChangeAnalysisRequest(BaseModel):
    """Request body for POST /api/v1/changes/analyze."""

    plan: Dict[str, Any] = Field(
        ..., description="Parsed JSON output from 'terraform show -json <planfile>'"
    )
    baseline_mode: BaselineMode = Field(
        default=BaselineMode.GCP,
        description="Baseline source: 'gcp' (live Cloud Asset Inventory) or 'plan_only' (Terraform prior_state/before)",
    )


class ChangeAnalysisResponse(BaseModel):
    """Full Phase 5 predictive change analysis response."""

    analysis_id: str
    project_id: str
    baseline_mode: BaselineMode
    baseline_source_label: str
    analysis_timestamp: datetime
    terraform_version: Optional[str] = None
    format_version: Optional[str] = None
    resource_changes: List[ParsedResourceChange] = Field(default_factory=list)
    before_finding_counts: SeverityCounts
    after_finding_counts: SeverityCounts
    finding_diff: FindingDiff
    before_path_counts: ClassificationCounts
    after_path_counts: ClassificationCounts
    attack_path_diff: AttackPathDiff
    after_graph: AttackGraphPayload
    risk_comparison: RiskComparison
    policy_decision: PolicyDecision
    permission_gaps: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
