"""Service layer for Module R: Security Reports."""

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import Report
from app.core.schemas import DataSource
from app.modules.reports.schemas import ReportCreateRequest


def list_reports(db: Session, module: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    stmt = select(Report).order_by(Report.created_at.desc()).limit(limit)
    if module:
        stmt = stmt.where(Report.module == module)
    rows = db.execute(stmt).scalars().all()
    return [_serialize(r) for r in rows]


def create_report(db: Session, payload: ReportCreateRequest, actor: str) -> dict[str, Any]:
    digest_basis = json.dumps(payload.model_dump(), sort_keys=True).encode("utf-8")
    row = Report(
        title=payload.title,
        report_type=payload.report_type,
        module=payload.module,
        report_format=payload.report_format,
        status="generated",
        sha256_hash=hashlib.sha256(digest_basis).hexdigest(),
        data_source=DataSource.DEMO_SIMULATED.value,
        summary=payload.summary or f"[SIMULATED] Report stub generated for module '{payload.module}'.",
        created_by=actor,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return _serialize(row)


def get_report(db: Session, report_id: int) -> dict[str, Any] | None:
    row = db.execute(select(Report).where(Report.id == report_id)).scalar_one_or_none()
    return _serialize(row) if row else None


def delete_report(db: Session, report_id: int) -> bool:
    row = db.execute(select(Report).where(Report.id == report_id)).scalar_one_or_none()
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


def _serialize(row: Report) -> dict[str, Any]:
    return {
        "id": row.id,
        "title": row.title,
        "report_type": row.report_type,
        "module": row.module,
        "report_format": row.report_format,
        "status": row.status,
        "sha256_hash": row.sha256_hash,
        "data_source": row.data_source,
        "summary": row.summary,
        "created_by": row.created_by,
        "created_at": row.created_at.isoformat(),
    }

