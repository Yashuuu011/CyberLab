"""Initial CyberLab schema (users, scopes, scans, results, alerts, reports, audit, modules).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(length=64), nullable=False, unique=True),
        sa.Column("email", sa.String(length=255), nullable=False, unique=True),
        sa.Column("hashed_password", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="viewer"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_username", "users", ["username"], unique=True)
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_role", "users", ["role"])

    op.create_table(
        "authorized_targets",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target", sa.String(length=255), nullable=False, unique=True),
        sa.Column("target_type", sa.String(length=32), nullable=False, server_default="host"),
        sa.Column("description", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("owner", sa.String(length=128), nullable=False, server_default="local-lab"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=False, server_default="system"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_authorized_targets_target", "authorized_targets", ["target"], unique=True)

    op.create_table(
        "security_scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("module", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("scan_type", sa.String(length=64), nullable=False, server_default="standard"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="completed"),
        sa.Column("data_source", sa.String(length=32), nullable=False, server_default="DEMO_SIMULATED"),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False, server_default="system"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_scans_module", "security_scans", ["module"])
    op.create_index("ix_security_scans_status", "security_scans", ["status"])
    op.create_index("ix_security_scans_created_at", "security_scans", ["created_at"])

    op.create_table(
        "scan_results",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("finding_type", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="INFO"),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("evidence_json", sa.JSON(), nullable=False),
        sa.Column("recommendation", sa.Text(), nullable=False, server_default=""),
        sa.Column("data_source", sa.String(length=32), nullable=False, server_default="DEMO_SIMULATED"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_results_scan_id", "scan_results", ["scan_id"])
    op.create_index("ix_scan_results_finding_type", "scan_results", ["finding_type"])
    op.create_index("ix_scan_results_severity", "scan_results", ["severity"])

    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("module", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="MEDIUM"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="open"),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("target", sa.String(length=255), nullable=True),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("data_source", sa.String(length=32), nullable=False, server_default="DEMO_SIMULATED"),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("security_scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("acknowledged_by", sa.String(length=64), nullable=True),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alerts_module", "alerts", ["module"])
    op.create_index("ix_alerts_severity", "alerts", ["severity"])
    op.create_index("ix_alerts_status", "alerts", ["status"])
    op.create_index("ix_alerts_created_at", "alerts", ["created_at"])

    op.create_table(
        "reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("report_type", sa.String(length=64), nullable=False, server_default="assessment"),
        sa.Column("module", sa.String(length=64), nullable=False, server_default="all"),
        sa.Column("report_format", sa.String(length=16), nullable=False, server_default="json"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="generated"),
        sa.Column("file_path", sa.String(length=512), nullable=True),
        sa.Column("sha256_hash", sa.String(length=64), nullable=True),
        sa.Column("data_source", sa.String(length=32), nullable=False, server_default="DEMO_SIMULATED"),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(length=64), nullable=False, server_default="system"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_reports_module", "reports", ["module"])
    op.create_index("ix_reports_created_at", "reports", ["created_at"])

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("actor_id", sa.Integer(), nullable=True),
        sa.Column("actor_username", sa.String(length=64), nullable=False, server_default="anonymous"),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("method", sa.String(length=16), nullable=False, server_default=""),
        sa.Column("path", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("status_code", sa.Integer(), nullable=False, server_default="200"),
        sa.Column("client_ip", sa.String(length=64), nullable=False, server_default="local"),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
    op.create_index("ix_audit_logs_entry_hash", "audit_logs", ["entry_hash"], unique=True)
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    op.create_table(
        "module_configs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("module_key", sa.String(length=64), nullable=False, unique=True),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("code", sa.String(length=8), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("mode", sa.String(length=32), nullable=False, server_default="interface_ready"),
        sa.Column("route_prefix", sa.String(length=64), nullable=False),
        sa.Column("config_json", sa.JSON(), nullable=False),
        sa.Column("updated_by", sa.String(length=64), nullable=False, server_default="system"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_module_configs_module_key", "module_configs", ["module_key"], unique=True)


def downgrade() -> None:
    op.drop_table("module_configs")
    op.drop_table("audit_logs")
    op.drop_table("reports")
    op.drop_table("alerts")
    op.drop_table("scan_results")
    op.drop_table("security_scans")
    op.drop_table("authorized_targets")
    op.drop_table("users")

