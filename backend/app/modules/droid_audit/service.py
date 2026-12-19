"""Service layer for Module D: DroidAudit (Phase 3 interface)."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import SecurityScan
from app.core.schemas import DataSource
from app.modules.droid_audit.schemas import ApkAnalysisRequest


def register_apk_analysis(db: Session, payload: ApkAnalysisRequest, actor: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    scan = SecurityScan(
        module="droid_audit",
        target=payload.package_name,
        scan_type="apk_static_preview",
        status="completed",
        data_source=DataSource.DEMO_SIMULATED.value,
        summary=f"[SIMULATED] Static APK metadata preview registered for {payload.package_name}.",
        metadata_json={"file_name": payload.file_name, "sha256": payload.sha256},
        created_by=actor,
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return {
        "id": scan.id,
        "package_name": payload.package_name,
        "file_name": payload.file_name,
        "data_source": scan.data_source,
        "status": scan.status,
    }


def list_analyses(db: Session, limit: int = 25) -> list[dict[str, Any]]:
    rows = db.execute(
        select(SecurityScan)
        .where(SecurityScan.module == "droid_audit")
        .order_by(SecurityScan.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        {
            "id": r.id,
            "target": r.target,
            "status": r.status,
            "data_source": r.data_source,
            "metadata_json": r.metadata_json,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]

