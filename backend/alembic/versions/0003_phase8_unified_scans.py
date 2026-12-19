"""Phase 8 unified scan & finding columns on existing scans and findings tables.

Revision ID: 0003_phase8_unified_scans
Revises: 0002_phase6_lab_schema
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_phase8_unified_scans"
down_revision: str | None = "0002_phase6_lab_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("scans") as batch_op:
        batch_op.add_column(sa.Column("scan_uid", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("module_name", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column("summary", sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
        )
        batch_op.add_column(
            sa.Column("error_message", sa.Text(), nullable=False, server_default="")
        )
        batch_op.create_index("ix_scans_scan_uid", ["scan_uid"], unique=True)
        batch_op.create_index("ix_scans_module_name", ["module_name"])

    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("recommendation", sa.Text(), nullable=False, server_default="")
        )


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_column("recommendation")

    with op.batch_alter_table("scans") as batch_op:
        batch_op.drop_index("ix_scans_module_name")
        batch_op.drop_index("ix_scans_scan_uid")
        batch_op.drop_column("error_message")
        batch_op.drop_column("summary")
        batch_op.drop_column("module_name")
        batch_op.drop_column("scan_uid")

