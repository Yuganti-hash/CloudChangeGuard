"""Create CloudChangeGuard Phase 2 PostgreSQL tables.

Revision ID: 0001_phase2_persistence
Revises:
Create Date: 2026-12-02 12:20:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_phase2_persistence"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=255), nullable=False),
        sa.Column("scan_type", sa.String(length=64), nullable=False),
        sa.Column("scan_mode", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("resource_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_scan_runs"),
    )
    op.create_index("ix_scan_runs_project_started", "scan_runs", ["project_id", "started_at"])
    op.create_index("ix_scan_runs_status_started", "scan_runs", ["status", "started_at"])
    op.create_index("ix_scan_runs_scan_type", "scan_runs", ["scan_type"])

    op.create_table(
        "cloud_resources",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=255), nullable=False),
        sa.Column("resource_name", sa.Text(), nullable=False),
        sa.Column("display_name", sa.String(length=512), nullable=True),
        sa.Column("asset_type", sa.String(length=255), nullable=False),
        sa.Column("location", sa.String(length=128), nullable=True),
        sa.Column("state", sa.String(length=64), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_deleted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.PrimaryKeyConstraint("id", name="pk_cloud_resources"),
        sa.UniqueConstraint("project_id", "resource_name", name="uq_cloud_resources_project_resource"),
    )
    op.create_index("ix_cloud_resources_project_id", "cloud_resources", ["project_id"])
    op.create_index("ix_cloud_resources_asset_type", "cloud_resources", ["asset_type"])
    op.create_index("ix_cloud_resources_last_seen_at", "cloud_resources", ["last_seen_at"])
    op.create_index("ix_cloud_resources_is_deleted", "cloud_resources", ["is_deleted"])

    op.create_table(
        "resource_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("resource_id", sa.String(length=36), nullable=False),
        sa.Column("scan_run_id", sa.String(length=36), nullable=False),
        sa.Column(
            "attributes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "iam_bindings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("config_hash", sa.String(length=64), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["resource_id"],
            ["cloud_resources.id"],
            name="fk_resource_snapshots_resource_id_cloud_resources",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_run_id"],
            ["scan_runs.id"],
            name="fk_resource_snapshots_scan_run_id_scan_runs",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_resource_snapshots"),
    )
    op.create_index(
        "ix_resource_snapshots_resource_captured",
        "resource_snapshots",
        ["resource_id", "captured_at"],
    )
    op.create_index("ix_resource_snapshots_scan_run_id", "resource_snapshots", ["scan_run_id"])
    op.create_index("ix_resource_snapshots_config_hash", "resource_snapshots", ["config_hash"])

    op.create_table(
        "change_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=255), nullable=False),
        sa.Column("resource_id", sa.String(length=36), nullable=False),
        sa.Column("scan_run_id", sa.String(length=36), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("before_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("after_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "diff_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("risk_delta", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("actor_email", sa.String(length=320), nullable=True),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["resource_id"],
            ["cloud_resources.id"],
            name="fk_change_events_resource_id_cloud_resources",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["scan_run_id"],
            ["scan_runs.id"],
            name="fk_change_events_scan_run_id_scan_runs",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_change_events"),
    )
    op.create_index(
        "ix_change_events_project_timestamp",
        "change_events",
        ["project_id", "event_timestamp"],
    )
    op.create_index(
        "ix_change_events_resource_timestamp",
        "change_events",
        ["resource_id", "event_timestamp"],
    )
    op.create_index("ix_change_events_scan_run_id", "change_events", ["scan_run_id"])
    op.create_index("ix_change_events_action", "change_events", ["action"])
    op.create_index("ix_change_events_classification", "change_events", ["classification"])

    op.create_table(
        "security_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=255), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column(
            "finding_status",
            sa.String(length=32),
            nullable=False,
            server_default="CONFIRMED",
        ),
        sa.Column("risk_classification", sa.String(length=64), nullable=False),
        sa.Column("affected_resource", sa.Text(), nullable=False),
        sa.Column("asset_type", sa.String(length=255), nullable=False),
        sa.Column(
            "evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_scan_run_id", sa.String(length=36), nullable=True),
        sa.Column("last_scan_run_id", sa.String(length=36), nullable=True),
        sa.ForeignKeyConstraint(
            ["first_scan_run_id"],
            ["scan_runs.id"],
            name="fk_security_findings_first_scan_run_id_scan_runs",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["last_scan_run_id"],
            ["scan_runs.id"],
            name="fk_security_findings_last_scan_run_id_scan_runs",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_security_findings"),
        sa.UniqueConstraint(
            "project_id",
            "rule_id",
            "affected_resource",
            name="uq_security_findings_project_rule_resource",
        ),
    )
    op.create_index(
        "ix_security_findings_project_status",
        "security_findings",
        ["project_id", "status"],
    )
    op.create_index("ix_security_findings_severity", "security_findings", ["severity"])
    op.create_index("ix_security_findings_last_scan", "security_findings", ["last_scan_run_id"])

    op.create_table(
        "attack_paths",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=255), nullable=False),
        sa.Column("scan_run_id", sa.String(length=36), nullable=False),
        sa.Column("path_id", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("scenario_type", sa.String(length=64), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("entry_point", sa.String(length=512), nullable=False),
        sa.Column("target_resource", sa.Text(), nullable=False),
        sa.Column(
            "affected_resources",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "node_sequence",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "steps",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("score_breakdown", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "missing_evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column(
            "graph_payload",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_run_id"],
            ["scan_runs.id"],
            name="fk_attack_paths_scan_run_id_scan_runs",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_attack_paths"),
    )
    op.create_index("ix_attack_paths_project_captured", "attack_paths", ["project_id", "captured_at"])
    op.create_index("ix_attack_paths_scan_run_id", "attack_paths", ["scan_run_id"])
    op.create_index("ix_attack_paths_classification", "attack_paths", ["classification"])
    op.create_index("ix_attack_paths_severity", "attack_paths", ["severity"])

    op.create_table(
        "policy_configurations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("config_key", sa.String(length=64), nullable=False),
        sa.Column(
            "policy_block_on_new_critical_finding",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("policy_block_on_risk_delta", sa.Integer(), nullable=False, server_default="30"),
        sa.Column(
            "policy_block_on_confirmed_path_score",
            sa.Integer(),
            nullable=False,
            server_default="80",
        ),
        sa.Column(
            "policy_warn_on_noncritical_finding",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "policy_warn_on_incomplete_data",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column("policy_warn_min_path_score", sa.Integer(), nullable=False, server_default="40"),
        sa.Column(
            "is_modified_from_defaults",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_policy_configurations"),
        sa.UniqueConstraint("config_key", name="uq_policy_configurations_config_key"),
    )


def downgrade() -> None:
    op.drop_table("policy_configurations")
    op.drop_index("ix_attack_paths_severity", table_name="attack_paths")
    op.drop_index("ix_attack_paths_classification", table_name="attack_paths")
    op.drop_index("ix_attack_paths_scan_run_id", table_name="attack_paths")
    op.drop_index("ix_attack_paths_project_captured", table_name="attack_paths")
    op.drop_table("attack_paths")
    op.drop_index("ix_security_findings_last_scan", table_name="security_findings")
    op.drop_index("ix_security_findings_severity", table_name="security_findings")
    op.drop_index("ix_security_findings_project_status", table_name="security_findings")
    op.drop_table("security_findings")
    op.drop_index("ix_change_events_classification", table_name="change_events")
    op.drop_index("ix_change_events_action", table_name="change_events")
    op.drop_index("ix_change_events_scan_run_id", table_name="change_events")
    op.drop_index("ix_change_events_resource_timestamp", table_name="change_events")
    op.drop_index("ix_change_events_project_timestamp", table_name="change_events")
    op.drop_table("change_events")
    op.drop_index("ix_resource_snapshots_config_hash", table_name="resource_snapshots")
    op.drop_index("ix_resource_snapshots_scan_run_id", table_name="resource_snapshots")
    op.drop_index("ix_resource_snapshots_resource_captured", table_name="resource_snapshots")
    op.drop_table("resource_snapshots")
    op.drop_index("ix_cloud_resources_is_deleted", table_name="cloud_resources")
    op.drop_index("ix_cloud_resources_last_seen_at", table_name="cloud_resources")
    op.drop_index("ix_cloud_resources_asset_type", table_name="cloud_resources")
    op.drop_index("ix_cloud_resources_project_id", table_name="cloud_resources")
    op.drop_table("cloud_resources")
    op.drop_index("ix_scan_runs_scan_type", table_name="scan_runs")
    op.drop_index("ix_scan_runs_status_started", table_name="scan_runs")
    op.drop_index("ix_scan_runs_project_started", table_name="scan_runs")
    op.drop_table("scan_runs")
