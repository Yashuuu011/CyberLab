"""Phase 6 SQLAlchemy 2.0 ORM models: Scans, Findings, LabTargets, ActivityLogs, Settings.

All constraints, foreign keys, indexes, and relationships are defined explicitly here
and managed through Alembic migrations.
"""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class LabTarget(Base):
    """Authorized laboratory target registry (Phase 6)."""

    __tablename__ = "lab_targets"
    __table_args__ = (
        CheckConstraint(
            "target_type IN ('host', 'ip', 'cidr', 'url', 'domain', 'app')",
            name="ck_lab_targets_type",
        ),
        CheckConstraint(
            "authorization_status IN ('authorized', 'pending', 'revoked')",
            name="ck_lab_targets_auth_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    target_name: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_address: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    authorization_status: Mapped[str] = mapped_column(
        String(32), default="pending", nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    scans: Mapped[list["Scan"]] = relationship(back_populates="lab_target")


class Scan(Base):
    """Phase 6 Scans table tracking laboratory scan lifecycle."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'cancelled')",
            name="ck_scans_status",
        ),
        Index("ix_scans_type_status", "scan_type", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_uid: Mapped[str | None] = mapped_column(String(36), unique=True, index=True, nullable=True)
    scan_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    module_name: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    target: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    lab_target_id: Mapped[int | None] = mapped_column(
        ForeignKey("lab_targets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False, index=True
    )

    lab_target: Mapped["LabTarget | None"] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class Finding(Base):
    """Phase 6 Findings table linked to Scans via foreign key (CASCADE delete)."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')",
            name="ck_findings_severity",
        ),
        Index("ix_findings_scan_severity", "scan_id", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="INFO", nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), default="general", nullable=False, index=True)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False, index=True
    )

    scan: Mapped["Scan"] = relationship(back_populates="findings")


class ActivityLog(Base):
    """Phase 6 ActivityLogs table recording platform/module actions."""

    __tablename__ = "activity_logs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('success', 'warning', 'error', 'blocked', 'info')",
            name="ck_activity_logs_status",
        ),
        Index("ix_activity_logs_module_created", "module", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    module: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="info", nullable=False, index=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False, index=True
    )


class Setting(Base):
    """Phase 6 Settings key-value table (never store plaintext secrets here)."""

    __tablename__ = "settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    setting_key: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    setting_value: Mapped[dict[str, Any] | str | int | bool | list[Any] | None] = mapped_column(
        JSON, nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False
    )

