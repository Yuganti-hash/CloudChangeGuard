"""Pydantic schemas for Phase 3 Security Misconfiguration Detection."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class FindingSeverity(str, Enum):
    """Severity levels for detected security findings."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingStatus(str, Enum):
    """Distinguishes verified observations from incomplete telemetry checks."""

    CONFIRMED = "CONFIRMED"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class SecurityFinding(BaseModel):
    """Normalized security finding produced by a deterministic detection rule."""

    rule_id: str = Field(..., description="Unique CloudChangeGuard rule identifier")
    title: str = Field(..., description="Short human-readable finding title")
    category: str = Field(..., description="Security domain (IAM, NETWORK, STORAGE, COMPUTE)")
    severity: FindingSeverity = Field(..., description="Proportional risk severity")
    status: FindingStatus = Field(
        ..., description="CONFIRMED when evidence is observed; INSUFFICIENT_DATA otherwise"
    )
    risk_classification: str = Field(
        ...,
        description="Contextual classification (e.g. DIRECT_EXPOSURE, PRIVILEGE_HYGIENE_RISK, HARDENING_GAP, UNVERIFIED_CONFIGURATION)",
    )
    affected_resource: str = Field(..., description="Full GCP resource name")
    asset_type: str = Field(..., description="GCP asset type of the evaluated resource")
    evidence: Dict[str, Any] = Field(
        default_factory=dict,
        description="Exact observed configuration fields supporting this finding",
    )
    explanation: str = Field(..., description="Contextual explanation of why this matters")
    remediation: str = Field(..., description="Concrete read-only remediation guidance")


class SeverityCounts(BaseModel):
    """Breakdown of findings by severity."""

    CRITICAL: int = 0
    HIGH: int = 0
    MEDIUM: int = 0
    LOW: int = 0
    INFO: int = 0


class SecurityScanResponse(BaseModel):
    """Response model for GET /api/v1/security/findings."""

    project_id: str
    mode: str
    scan_timestamp: datetime
    collection_timestamp: Optional[datetime] = None
    cache_status: str = "miss"
    resources_scanned: int
    iam_policies_scanned: int
    confirmed_finding_count: int
    insufficient_data_count: int
    severity_counts: SeverityCounts
    permission_gaps: List[str] = Field(
        default_factory=list,
        description="Any read-only permission gaps encountered during collection",
    )
    findings: List[SecurityFinding] = Field(default_factory=list)


class IamBindingRecord(BaseModel):
    """Normalized single IAM role binding."""

    role: str
    members: List[str] = Field(default_factory=list)


class IamPolicyRecord(BaseModel):
    """Normalized IAM policy associated with a GCP resource."""

    resource: str
    asset_type: str
    project: Optional[str] = None
    bindings: List[IamBindingRecord] = Field(default_factory=list)


class DetailedAssetResource(BaseModel):
    """Normalized GCP resource enriched with read_mask configuration attributes."""

    name: str
    display_name: Optional[str] = None
    asset_type: str
    location: Optional[str] = None
    state: Optional[str] = None
    project: Optional[str] = None
    labels: Dict[str, str] = Field(default_factory=dict)
    network_tags: List[str] = Field(default_factory=list)
    attributes: Dict[str, Any] = Field(default_factory=dict)


class SecurityCollectionSnapshot(BaseModel):
    """Read-only collection bundle passed into the security rule engine."""

    project_id: str
    mode: str
    collection_timestamp: datetime
    cache_status: str = "miss"
    resources: List[DetailedAssetResource] = Field(default_factory=list)
    iam_policies: List[IamPolicyRecord] = Field(default_factory=list)
    permission_gaps: List[str] = Field(default_factory=list)
