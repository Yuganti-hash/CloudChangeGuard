"""SQLAlchemy 2.x ORM models for CloudChangeGuard Phase 2 PostgreSQL persistence."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _new_uuid() -> str:
    return str(uuid4())


class ScanRun(Base):
    """Execution record for each inventory or security snapshot scan."""

    __tablename__ = "scan_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_type: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    snapshots: Mapped[List["ResourceSnapshot"]] = relationship(
        back_populates="scan_run",
        cascade="all, delete-orphan",
    )
    change_events: Mapped[List["ChangeEvent"]] = relationship(
        back_populates="scan_run",
        cascade="all, delete-orphan",
    )
    attack_paths: Mapped[List["AttackPathRecord"]] = relationship(
        back_populates="scan_run",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        Index("ix_scan_runs_project_started", "project_id", "started_at"),
        Index("ix_scan_runs_status_started", "status", "started_at"),
        Index("ix_scan_runs_scan_type", "scan_type"),
    )


class CloudResource(Base):
    """Canonical tracked cloud resource record across historical scans."""

    __tablename__ = "cloud_resources"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_name: Mapped[str] = mapped_column(Text, nullable=False)
    display_name: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    asset_type: Mapped[str] = mapped_column(String(255), nullable=False)
    location: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    state: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    snapshots: Mapped[List["ResourceSnapshot"]] = relationship(
        back_populates="resource",
        cascade="all, delete-orphan",
    )
    change_events: Mapped[List["ChangeEvent"]] = relationship(
        back_populates="resource",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        UniqueConstraint("project_id", "resource_name", name="uq_cloud_resources_project_resource"),
        Index("ix_cloud_resources_project_id", "project_id"),
        Index("ix_cloud_resources_asset_type", "asset_type"),
        Index("ix_cloud_resources_last_seen_at", "last_seen_at"),
        Index("ix_cloud_resources_is_deleted", "is_deleted"),
    )


class ResourceSnapshot(Base):
    """Point-in-time sanitized configuration snapshot of a tracked cloud resource."""

    __tablename__ = "resource_snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    resource_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cloud_resources.id", ondelete="CASCADE"),
        nullable=False,
    )
    scan_run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scan_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    attributes: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    iam_bindings: Mapped[List[Dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    config_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    resource: Mapped["CloudResource"] = relationship(back_populates="snapshots")
    scan_run: Mapped["ScanRun"] = relationship(back_populates="snapshots")

    __table_args__ = (
        Index("ix_resource_snapshots_resource_captured", "resource_id", "captured_at"),
        Index("ix_resource_snapshots_scan_run_id", "scan_run_id"),
        Index("ix_resource_snapshots_config_hash", "config_hash"),
    )


class ChangeEvent(Base):
    """Detected resource creation, modification, or deletion event between scans."""

    __tablename__ = "change_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cloud_resources.id", ondelete="CASCADE"),
        nullable=False,
    )
    scan_run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scan_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    before_state: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    after_state: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    diff_summary: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    risk_delta: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    actor_email: Mapped[Optional[str]] = mapped_column(String(320), nullable=True)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    resource: Mapped["CloudResource"] = relationship(back_populates="change_events")
    scan_run: Mapped["ScanRun"] = relationship(back_populates="change_events")

    __table_args__ = (
        Index("ix_change_events_project_timestamp", "project_id", "event_timestamp"),
        Index("ix_change_events_resource_timestamp", "resource_id", "event_timestamp"),
        Index("ix_change_events_scan_run_id", "scan_run_id"),
        Index("ix_change_events_action", "action"),
        Index("ix_change_events_classification", "classification"),
    )


class SecurityFindingRecord(Base):
    """Persisted security finding with lifecycle status (OPEN / RESOLVED)."""

    __tablename__ = "security_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(String(255), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN")
    finding_status: Mapped[str] = mapped_column(String(32), nullable=False, default="CONFIRMED")
    risk_classification: Mapped[str] = mapped_column(String(64), nullable=False)
    affected_resource: Mapped[str] = mapped_column(Text, nullable=False)
    asset_type: Mapped[str] = mapped_column(String(255), nullable=False)
    evidence: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    first_scan_run_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("scan_runs.id", ondelete="SET NULL"),
        nullable=True,
    )
    last_scan_run_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("scan_runs.id", ondelete="SET NULL"),
        nullable=True,
    )

    __table_args__ = (
        UniqueConstraint(
            "project_id",
            "rule_id",
            "affected_resource",
            name="uq_security_findings_project_rule_resource",
        ),
        Index("ix_security_findings_project_status", "project_id", "status"),
        Index("ix_security_findings_severity", "severity"),
        Index("ix_security_findings_last_scan", "last_scan_run_id"),
    )


class AttackPathRecord(Base):
    """Persisted Phase 4 NetworkX attack-path result and graph payload."""

    __tablename__ = "attack_paths"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scan_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    path_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    scenario_type: Mapped[str] = mapped_column(String(64), nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    entry_point: Mapped[str] = mapped_column(String(512), nullable=False)
    target_resource: Mapped[str] = mapped_column(Text, nullable=False)
    affected_resources: Mapped[List[str]] = mapped_column(JSONB, nullable=False, default=list)
    node_sequence: Mapped[List[str]] = mapped_column(JSONB, nullable=False, default=list)
    steps: Mapped[List[Dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    score_breakdown: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    missing_evidence: Mapped[List[str]] = mapped_column(JSONB, nullable=False, default=list)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    graph_payload: Mapped[Dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    scan_run: Mapped["ScanRun"] = relationship(back_populates="attack_paths")

    __table_args__ = (
        Index("ix_attack_paths_project_captured", "project_id", "captured_at"),
        Index("ix_attack_paths_scan_run_id", "scan_run_id"),
        Index("ix_attack_paths_classification", "classification"),
        Index("ix_attack_paths_severity", "severity"),
    )


class PolicyConfiguration(Base):
    """Persisted security policy thresholds configured in Settings."""

    __tablename__ = "policy_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    config_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, default="default")
    policy_block_on_new_critical_finding: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    policy_block_on_risk_delta: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    policy_block_on_confirmed_path_score: Mapped[int] = mapped_column(Integer, nullable=False, default=80)
    policy_warn_on_noncritical_finding: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    policy_warn_on_incomplete_data: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    policy_warn_min_path_score: Mapped[int] = mapped_column(Integer, nullable=False, default=40)
    is_modified_from_defaults: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ProcessedPubSubEvent(Base):
    """Transactional deduplication and processing ledger for Phase 3 Pub/Sub events."""

    __tablename__ = "processed_pubsub_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    dedup_key: Mapped[str] = mapped_column(String(128), nullable=False)
    pubsub_message_id: Mapped[str] = mapped_column(String(128), nullable=False)
    event_source: Mapped[str] = mapped_column(String(32), nullable=False)
    project_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    resource_name: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    event_timestamp: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    processing_status: Mapped[str] = mapped_column(String(32), nullable=False)
    change_event_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("change_events.id", ondelete="SET NULL"),
        nullable=True,
    )
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    processed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("dedup_key", name="uq_processed_pubsub_events_dedup_key"),
        Index("ix_processed_pubsub_events_message_id", "pubsub_message_id"),
        Index("ix_processed_pubsub_events_project_ts", "project_id", "processed_at"),
        Index("ix_processed_pubsub_events_status", "processing_status"),
    )


class AuditActorCorrelation(Base):
    """Sanitized Cloud Audit Log actor attribution records for delayed/out-of-order feeds."""

    __tablename__ = "audit_actor_correlations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    dedup_key: Mapped[str] = mapped_column(String(128), nullable=False)
    project_id: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_name: Mapped[str] = mapped_column(Text, nullable=False)
    actor_email: Mapped[Optional[str]] = mapped_column(String(320), nullable=True)
    method_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    service_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    audit_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    matched_change_event_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("change_events.id", ondelete="SET NULL", name="fk_audit_corr_change_event"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("dedup_key", name="uq_audit_actor_correlations_dedup_key"),
        Index(
            "ix_audit_actor_correlations_lookup",
            "project_id",
            "audit_timestamp",
        ),
    )
