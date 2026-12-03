"""Pydantic schemas for Phase 4 Attack-Path Analysis."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.security import SeverityCounts


class PathClassification(str, Enum):
    """Distinguishes verified configuration chains from conditional or incomplete ones."""

    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    INCOMPLETE = "INCOMPLETE"


class GraphNode(BaseModel):
    """Serializable representation of a NetworkX attack-graph node."""

    id: str
    label: str
    node_type: str = Field(
        ...,
        description="ENTRY | PRINCIPAL | ROLE | RESOURCE | NETWORK",
    )
    asset_type: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Serializable representation of a NetworkX directed edge with evidence."""

    id: str
    source: str
    target: str
    relation: str
    verified: bool
    evidence: Dict[str, Any] = Field(default_factory=dict)
    missing_evidence: List[str] = Field(default_factory=list)


class AttackGraphPayload(BaseModel):
    """Serialized directed graph returned to the frontend for visualization."""

    node_count: int
    edge_count: int
    nodes: List[GraphNode] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    """Transparent 0-100 risk score sub-components."""

    exposure: int = 0
    privilege: int = 0
    reachability: int = 0
    impact: int = 0
    total: int = 0


class AttackPathStep(BaseModel):
    """Single hop along a discovered attack path."""

    step_number: int
    source: str
    target: str
    relation: str
    verified: bool
    description: str
    evidence: Dict[str, Any] = Field(default_factory=dict)


class AttackPath(BaseModel):
    """Structured attack path with classification, evidence, score, and remediation."""

    path_id: str
    title: str
    scenario_type: str
    classification: PathClassification
    severity: str
    risk_score: Optional[int] = Field(
        default=None,
        description="0-100 risk score when verifiable; None for INCOMPLETE paths",
    )
    score_breakdown: Optional[ScoreBreakdown] = None
    entry_point: str
    target_resource: str
    affected_resources: List[str] = Field(default_factory=list)
    node_sequence: List[str] = Field(default_factory=list)
    steps: List[AttackPathStep] = Field(default_factory=list)
    missing_evidence: List[str] = Field(default_factory=list)
    explanation: str
    remediation: str


class ClassificationCounts(BaseModel):
    """Count of paths by classification."""

    CONFIRMED: int = 0
    POTENTIAL: int = 0
    INCOMPLETE: int = 0


class AttackPathResponse(BaseModel):
    """Response model for GET /api/v1/security/attack-paths."""

    project_id: str
    mode: str
    analysis_timestamp: datetime
    collection_timestamp: Optional[datetime] = None
    cache_status: str = "miss"
    resources_analyzed: int
    iam_policies_analyzed: int
    classification_counts: ClassificationCounts
    severity_counts: SeverityCounts
    permission_gaps: List[str] = Field(default_factory=list)
    graph: AttackGraphPayload
    attack_paths: List[AttackPath] = Field(default_factory=list)
