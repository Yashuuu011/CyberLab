"""Service layer for Tool 5: Traffic Analyzer (offline PCAP/PCAPNG storage + DB persistence)."""

import uuid
from pathlib import Path
from typing import Any

from fastapi import UploadFile
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core import crud
from app.core.schemas import DataSource
from app.tools.traffic_analyzer.engine import analyze_pcap_file


def save_pcap_upload(upload: UploadFile, max_bytes: int) -> tuple[Path, str]:
    settings = get_settings()
    pcap_dir = settings.data_dir / "pcaps"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(upload.filename or "capture.pcap").name[:128]
    if not safe_name.lower().endswith((".pcap", ".pcapng")):
        raise ValueError("Only .pcap and .pcapng files are accepted.")

    dest = pcap_dir / f"{uuid.uuid4().hex}{Path(safe_name).suffix.lower()}"
    total = 0
    try:
        with dest.open("wb") as out:
            while chunk := upload.file.read(65536):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Capture exceeds {max_bytes // (1024 * 1024)} MB safety limit.")
                out.write(chunk)
    except Exception:
        if dest.exists():
            dest.unlink(missing_ok=True)
        raise
    return dest, safe_name


def run_and_store_pcap_analysis(db: Session, upload: UploadFile) -> dict[str, Any]:
    max_bytes = get_settings().max_pcap_size_mb * 1024 * 1024
    dest, safe_name = save_pcap_upload(upload, max_bytes=max_bytes)

    # Parse and validate capture format before inserting a scan row
    try:
        result = analyze_pcap_file(dest, safe_name)
    except ValueError as exc:
        dest.unlink(missing_ok=True)
        crud.create_activity_log(
            db,
            action="traffic_analysis.rejected",
            module="traffic_analyzer",
            status="blocked",
            details={"file_name": safe_name, "reason": str(exc)},
        )
        raise

    scan = crud.create_scan(db, scan_type="traffic_analysis", target=safe_name, status="running")
    crud.update_scan_status(db, scan.id, "running")
    try:
        for anom in result["anomalies"]:
            crud.create_finding(
                db,
                scan_id=scan.id,
                title=anom["title"],
                description=anom["description"],
                severity=anom["severity"],
                category=anom["category"],
                evidence={"file_name": safe_name, "capture_format": result["capture_format"]},
            )
        crud.update_scan_status(db, scan.id, "completed")
        crud.create_activity_log(
            db,
            action="traffic_analysis.completed",
            module="traffic_analyzer",
            status="success",
            details={
                "scan_id": scan.id,
                "packet_count": result["packet_count"],
                "anomalies": len(result["anomalies"]),
            },
        )
        return {"scan_id": scan.id, "data_source": DataSource.REAL_IMPORTED.value, **result}
    except Exception as exc:
        crud.update_scan_status(db, scan.id, "failed")
        crud.create_activity_log(
            db,
            action="traffic_analysis.failed",
            module="traffic_analyzer",
            status="error",
            details={"scan_id": scan.id, "error": exc.__class__.__name__},
        )
        raise


def get_traffic_history(db: Session, limit: int = 20) -> list[dict[str, Any]]:
    scans = crud.list_scans(db, scan_type="traffic_analysis", limit=limit)
    out = []
    for s in scans:
        count = len(crud.list_findings(db, scan_id=s.id, limit=50))
        out.append(
            {
                "scan_id": s.id,
                "target": s.target,
                "status": s.status,
                "anomaly_count": count,
                "data_source": DataSource.REAL_IMPORTED.value,
                "created_at": s.created_at.isoformat(),
            }
        )
    return out

