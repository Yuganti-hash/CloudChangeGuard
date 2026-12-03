"""Add Phase 3 Pub/Sub event deduplication and audit actor correlation tables.

Revision ID: 0002_phase3_pubsub_events
Revises: 0001_phase2_persistence
Create Date: 2026-12-02 13:32:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_phase3_pubsub_events"
down_revision: Union[str, Sequence[str], None] = "0001_phase2_persistence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "processed_pubsub_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("dedup_key", sa.String(length=128), nullable=False),
        sa.Column("pubsub_message_id", sa.String(length=128), nullable=False),
        sa.Column("event_source", sa.String(length=32), nullable=False),
        sa.Column("project_id", sa.String(length=255), nullable=True),
        sa.Column("resource_name", sa.Text(), nullable=True),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("processing_status", sa.String(length=32), nullable=False),
        sa.Column("change_event_id", sa.String(length=36), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["change_event_id"],
            ["change_events.id"],
            name="fk_processed_pubsub_events_change_event_id_change_events",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_processed_pubsub_events"),
        sa.UniqueConstraint("dedup_key", name="uq_processed_pubsub_events_dedup_key"),
    )
    op.create_index(
        "ix_processed_pubsub_events_message_id",
        "processed_pubsub_events",
        ["pubsub_message_id"],
    )
    op.create_index(
        "ix_processed_pubsub_events_project_ts",
        "processed_pubsub_events",
        ["project_id", "processed_at"],
    )
    op.create_index(
        "ix_processed_pubsub_events_status",
        "processed_pubsub_events",
        ["processing_status"],
    )

    op.create_table(
        "audit_actor_correlations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("dedup_key", sa.String(length=128), nullable=False),
        sa.Column("project_id", sa.String(length=255), nullable=False),
        sa.Column("resource_name", sa.Text(), nullable=False),
        sa.Column("actor_email", sa.String(length=320), nullable=True),
        sa.Column("method_name", sa.String(length=255), nullable=True),
        sa.Column("service_name", sa.String(length=255), nullable=True),
        sa.Column("audit_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("matched_change_event_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["matched_change_event_id"],
            ["change_events.id"],
            name="fk_audit_corr_change_event",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_audit_actor_correlations"),
        sa.UniqueConstraint("dedup_key", name="uq_audit_actor_correlations_dedup_key"),
    )
    op.create_index(
        "ix_audit_actor_correlations_lookup",
        "audit_actor_correlations",
        ["project_id", "audit_timestamp"],
    )


def downgrade() -> None:
    op.drop_index("ix_audit_actor_correlations_lookup", table_name="audit_actor_correlations")
    op.drop_table("audit_actor_correlations")
    op.drop_index("ix_processed_pubsub_events_status", table_name="processed_pubsub_events")
    op.drop_index("ix_processed_pubsub_events_project_ts", table_name="processed_pubsub_events")
    op.drop_index("ix_processed_pubsub_events_message_id", table_name="processed_pubsub_events")
    op.drop_table("processed_pubsub_events")
