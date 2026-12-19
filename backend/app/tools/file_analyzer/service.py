"""Service layer for Tool 4: File Analyzer (quarantined static storage + DB persistence)."""

import uuid
from pathlib import Path
from typing import Any

from fastapi import UploadFile
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core import crud
from app.core.schemas import DataSource
from app.tools.file_analyzer.engine import analyze_static_file


def save_quarantined_upload(upload: UploadFile, max_bytes: int) -> tuple[Path, str]:
    settings = get_settings()
    vault_dir = settings.data_dir / "vault"
    vault_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(upload.filename or "sample.bin").name[:128]
    quarantine_path = vault_dir / f"{uuid.uuid4().hex}.quarantine"

    total = 0
    try:
        with quarantine_path.open("wb") as out:
            while chunk := upload.file.read(65536):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"File exceeds {max_bytes // (1024 * 1024)} MB safety limit.")
                out.write(chunk)
    except Exception:
        if quarantine_path.exists():
            quarantine_path.unlink(missing_ok=True)
        raise
    return quarantine_path, safe_name


def run_and_store_file_analysis(db: Session, upload: UploadFile) -> dict[str, Any]:
    max_bytes = get_settings().max_sample_size_mb * 1024 * 1024
    q_path, safe_name = save_quarantined_upload(upload, max_bytes=max_bytes)

    scan = crud.create_scan(db, scan_type="file_analysis", target=safe_name, status="running")
    crud.update_scan_status(db, scan.id, "running")

    try:
        result = analyze_static_file(q_path, safe_name)
        for ind in result["indicators"]:
            crud.create_finding(
                db,
                scan_id=scan.id,
                title=ind["title"],
                description=ind["description"],
                severity=ind["severity"],
                category=ind["category"],
                evidence={"sha256": result["hashes"]["sha256"], "file_name": safe_name},
            )
        crud.update_scan_status(db, scan.id, "completed")
        crud.create_activity_log(
            db,
            action="file_analysis.completed",
            module="file_analyzer",
            status="success",
            details={
                "scan_id": scan.id,
                "sha256": result["hashes"]["sha256"],
                "size_bytes": result["size_bytes"],
                "executed_on_host": False,
            },
        )
        return {
            "scan_id": scan.id,
            "data_source": DataSource.REAL_IMPORTED.value,
            "quarantine_id": q_path.name,
            **result,
        }
    except Exception as exc:
        crud.update_scan_status(db, scan.id, "failed")
        crud.create_activity_log(
            db,
            action="file_analysis.failed",
            module="file_analyzer",
            status="error",
            details={"scan_id": scan.id, "error": exc.__class__.__name__},
        )
        raise


def get_file_history(db: Session, limit: int = 20) -> list[dict[str, Any]]:
    scans = crud.list_scans(db, scan_type="file_analysis", limit=limit)
    out = []
    for s in scans:
        findings = crud.list_findings(db, scan_id=s.id, limit=50)
        out.append(
            {
                "scan_id": s.id,
                "target": s.target,
                "status": s.status,
                "indicator_count": len(findings),
                "data_source": DataSource.REAL_IMPORTED.value,
                "created_at": s.created_at.isoformat(),
            }
        )
    return out

