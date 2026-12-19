"""Phase 6 lab schema: lab_targets, scans, findings, activity_logs, settings.

Revision ID: 0002_phase6_lab_schema
Revises: 0001_initial_schema
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_phase6_lab_schema"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "lab_targets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target_name", sa.String(length=128), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_address", sa.String(length=255), nullable=False, unique=True),
        sa.Column("authorization_status", sa.String(length=32), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "target_type IN ('host', 'ip', 'cidr', 'url', 'domain', 'app')",
            name="ck_lab_targets_type",
        ),
        sa.CheckConstraint(
            "authorization_status IN ('authorized', 'pending', 'revoked')",
            name="ck_lab_targets_auth_status",
        ),
    )
    op.create_index("ix_lab_targets_id", "lab_targets", ["id"])
    op.create_index("ix_lab_targets_target_type", "lab_targets", ["target_type"])
    op.create_index("ix_lab_targets_target_address", "lab_targets", ["target_address"], unique=True)
    op.create_index("ix_lab_targets_authorization_status", "lab_targets", ["authorization_status"])

    op.create_table(
        "scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scan_type", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column(
            "lab_target_id",
            sa.Integer(),
            sa.ForeignKey("lab_targets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_scans_status",
        ),
    )
    op.create_index("ix_scans_id", "scans", ["id"])
    op.create_index("ix_scans_scan_type", "scans", ["scan_type"])
    op.create_index("ix_scans_target", "scans", ["target"])
    op.create_index("ix_scans_status", "scans", ["status"])
    op.create_index("ix_scans_lab_target_id", "scans", ["lab_target_id"])
    op.create_index("ix_scans_created_at", "scans", ["created_at"])
    op.create_index("ix_scans_type_status", "scans", ["scan_type", "status"])

    op.create_table(
        "findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "scan_id",
            sa.Integer(),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="INFO"),
        sa.Column("category", sa.String(length=64), nullable=False, server_default="general"),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')",
            name="ck_findings_severity",
        ),
    )
    op.create_index("ix_findings_id", "findings", ["id"])
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_category", "findings", ["category"])
    op.create_index("ix_findings_created_at", "findings", ["created_at"])
    op.create_index("ix_findings_scan_severity", "findings", ["scan_id", "severity"])

    op.create_table(
        "activity_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("module", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="info"),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('success', 'warning', 'error', 'blocked', 'info')",
            name="ck_activity_logs_status",
        ),
    )
    op.create_index("ix_activity_logs_id", "activity_logs", ["id"])
    op.create_index("ix_activity_logs_action", "activity_logs", ["action"])
    op.create_index("ix_activity_logs_module", "activity_logs", ["module"])
    op.create_index("ix_activity_logs_status", "activity_logs", ["status"])
    op.create_index("ix_activity_logs_created_at", "activity_logs", ["created_at"])
    op.create_index("ix_activity_logs_module_created", "activity_logs", ["module", "created_at"])

    op.create_table(
        "settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("setting_key", sa.String(length=128), nullable=False, unique=True),
        sa.Column("setting_value", sa.JSON(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_settings_id", "settings", ["id"])
    op.create_index("ix_settings_setting_key", "settings", ["setting_key"], unique=True)


def downgrade() -> None:
    op.drop_table("settings")
    op.drop_table("activity_logs")
    op.drop_table("findings")
    op.drop_table("scans")
    op.drop_table("lab_targets")

