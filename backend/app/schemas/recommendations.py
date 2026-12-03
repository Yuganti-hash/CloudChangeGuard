"""Pydantic schemas for Phase 6A Security Remediation Centre."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.security import FindingSeverity, FindingStatus


class RemediationStatus(str, Enum):
    """Honest remediation lifecycle status derived from security scans."""

    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    RESOLVED = "RESOLVED"


class TerraformSnippet(BaseModel):
    """Illustrative Terraform remediation snippet with explicit placeholders."""

    resource_type: str
    hcl: str
    placeholders: List[str] = Field(default_factory=list)
    review_notice: str = (
        "Illustrative Terraform example only. Replace all <PLACEHOLDER> values "
        "and run 'terraform plan' for human review before applying."
    )


class SecurityRecommendation(BaseModel):
    """Actionable remediation guidance derived from an observed security finding."""

    recommendation_id: str
    finding_id: str
    title: str
    severity: FindingSeverity
    finding_status: FindingStatus
    remediation_status: RemediationStatus
    category: str
    affected_resource: str
    resource_type: str
    problem_explanation: str
    why_it_matters: str
    recommended_remediation: str
    expected_improvement: str
    verification_instructions: List[str] = Field(default_factory=list)
    missing_information: List[str] = Field(default_factory=list)
    terraform_example: Optional[TerraformSnippet] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)
    verified_resolved_at: Optional[datetime] = None


class RecommendationSummary(BaseModel):
    """Aggregate counts derived strictly from scanned findings."""

    total_recommendations: int = 0
    open_count: int = 0
    in_progress_count: int = 0
    resolved_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0


class RecommendationsResponse(BaseModel):
    """Response model for GET /api/v1/recommendations."""

    project_id: str
    mode: str
    generated_at: datetime
    collection_timestamp: Optional[datetime] = None
    cache_status: str = "miss"
    resources_scanned: int
    iam_policies_scanned: int
    summary: RecommendationSummary
    status_tracking_note: str
    permission_gaps: List[str] = Field(default_factory=list)
    recommendations: List[SecurityRecommendation] = Field(default_factory=list)
