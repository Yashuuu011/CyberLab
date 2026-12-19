"""Reusable parameterized SQLAlchemy 2.0 CRUD operations for Phase 6 lab models."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.lab_models import ActivityLog, Finding, LabTarget, Scan, Setting


# ---------------------------------------------------------------------------
# LabTargets CRUD
# ---------------------------------------------------------------------------
def create_lab_target(
    db: Session,
    *,
    target_name: str,
    target_type: str,
    target_address: str,
    authorization_status: str = "pending",
) -> LabTarget:
    row = LabTarget(
        target_name=target_name.strip(),
        target_type=target_type.strip().lower(),
        target_address=target_address.strip().lower(),
        authorization_status=authorization_status.strip().lower(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def get_lab_target(db: Session, target_id: int) -> LabTarget | None:
    return db.execute(select(LabTarget).where(LabTarget.id == target_id)).scalar_one_or_none()


def list_lab_targets(db: Session, *, authorization_status: str | None = None, limit: int = 100) -> list[LabTarget]:
    stmt = select(LabTarget).order_by(LabTarget.id.asc()).limit(limit)
    if authorization_status:
        stmt = stmt.where(LabTarget.authorization_status == authorization_status.lower())
    return list(db.execute(stmt).scalars().all())


def update_lab_target_status(
    db: Session, target_id: int, authorization_status: str
) -> LabTarget | None:
    row = get_lab_target(db, target_id)
    if row is None:
        return None
    row.authorization_status = authorization_status.strip().lower()
    db.commit()
    db.refresh(row)
    return row


def delete_lab_target(db: Session, target_id: int) -> bool:
    row = get_lab_target(db, target_id)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


# ---------------------------------------------------------------------------
# Scans CRUD
# ---------------------------------------------------------------------------
def create_scan(
    db: Session,
    *,
    scan_type: str,
    target: str,
    status: str = "queued",
    lab_target_id: int | None = None,
    started_at: datetime | None = None,
    scan_uid: str | None = None,
    module_name: str | None = None,
    summary: dict[str, Any] | None = None,
    error_message: str = "",
) -> Scan:
    row = Scan(
        scan_uid=scan_uid,
        scan_type=scan_type.strip().lower(),
        module_name=module_name.strip().lower() if module_name else None,
        target=target.strip(),
        status=status.strip().lower(),
        lab_target_id=lab_target_id,
        started_at=started_at,
        summary=summary or {},
        error_message=error_message,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def get_scan(db: Session, scan_id: int) -> Scan | None:
    return db.execute(select(Scan).where(Scan.id == scan_id)).scalar_one_or_none()


def list_scans(
    db: Session, *, status: str | None = None, scan_type: str | None = None, limit: int = 50
) -> list[Scan]:
    stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
    if status:
        stmt = stmt.where(Scan.status == status.lower())
    if scan_type:
        stmt = stmt.where(Scan.scan_type == scan_type.lower())
    return list(db.execute(stmt).scalars().all())


def update_scan_status(db: Session, scan_id: int, status: str) -> Scan | None:
    row = get_scan(db, scan_id)
    if row is None:
        return None
    normalized = status.strip().lower()
    row.status = normalized
    now = datetime.now(timezone.utc)
    if normalized == "running" and row.started_at is None:
        row.started_at = now
    if normalized in ("completed", "failed", "cancelled"):
        row.completed_at = now
    db.commit()
    db.refresh(row)
    return row


def delete_scan(db: Session, scan_id: int) -> bool:
    row = get_scan(db, scan_id)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


# ---------------------------------------------------------------------------
# Findings CRUD
# ---------------------------------------------------------------------------
def create_finding(
    db: Session,
    *,
    scan_id: int,
    title: str,
    severity: str,
    category: str = "general",
    description: str = "",
    evidence: dict[str, Any] | None = None,
    recommendation: str = "",
) -> Finding:
    row = Finding(
        scan_id=scan_id,
        title=title.strip(),
        description=description,
        severity=severity.strip().upper(),
        category=category.strip().lower(),
        evidence=evidence or {},
        recommendation=recommendation,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def get_finding(db: Session, finding_id: int) -> Finding | None:
    return db.execute(select(Finding).where(Finding.id == finding_id)).scalar_one_or_none()


def list_findings(
    db: Session, *, scan_id: int | None = None, severity: str | None = None, limit: int = 100
) -> list[Finding]:
    stmt = select(Finding).order_by(Finding.created_at.desc()).limit(limit)
    if scan_id is not None:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity.upper())
    return list(db.execute(stmt).scalars().all())


def delete_finding(db: Session, finding_id: int) -> bool:
    row = get_finding(db, finding_id)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


# ---------------------------------------------------------------------------
# ActivityLogs CRUD
# ---------------------------------------------------------------------------
def create_activity_log(
    db: Session,
    *,
    action: str,
    module: str,
    status: str = "info",
    details: dict[str, Any] | None = None,
) -> ActivityLog:
    row = ActivityLog(
        action=action.strip(),
        module=module.strip().lower(),
        status=status.strip().lower(),
        details=details or {},
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def list_activity_logs(
    db: Session, *, module: str | None = None, status: str | None = None, limit: int = 100
) -> list[ActivityLog]:
    stmt = select(ActivityLog).order_by(ActivityLog.created_at.desc()).limit(limit)
    if module:
        stmt = stmt.where(ActivityLog.module == module.lower())
    if status:
        stmt = stmt.where(ActivityLog.status == status.lower())
    return list(db.execute(stmt).scalars().all())


# ---------------------------------------------------------------------------
# Settings CRUD (Upsert — never store plaintext secrets)
# ---------------------------------------------------------------------------
def upsert_setting(db: Session, key: str, value: Any) -> Setting:
    normalized = key.strip().lower()
    row = db.execute(select(Setting).where(Setting.setting_key == normalized)).scalar_one_or_none()
    if row is None:
        row = Setting(setting_key=normalized, setting_value=value)
        db.add(row)
    else:
        row.setting_value = value
    db.commit()
    db.refresh(row)
    return row


def get_setting(db: Session, key: str) -> Setting | None:
    return db.execute(
        select(Setting).where(Setting.setting_key == key.strip().lower())
    ).scalar_one_or_none()


def list_settings(db: Session) -> list[Setting]:
    return list(db.execute(select(Setting).order_by(Setting.setting_key.asc())).scalars().all())


def delete_setting(db: Session, key: str) -> bool:
    row = get_setting(db, key)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True

