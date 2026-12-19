"""Service layer for Tool 2: Website Reconnaissance."""

from typing import Any

from sqlalchemy.orm import Session

from app.core import crud
from app.core.schemas import DataSource
from app.tools.web_recon.engine import perform_web_recon
from app.tools.web_recon.schemas import WebReconRequest


def run_and_store_recon(db: Session, payload: WebReconRequest) -> dict[str, Any]:
    scan = crud.create_scan(db, scan_type="web_recon", target=payload.url, status="running")
    crud.update_scan_status(db, scan.id, "running")
    try:
        result = perform_web_recon(
            payload.url,
            check_dns=payload.check_dns,
            check_tls=payload.check_tls,
            timeout_seconds=payload.timeout_seconds,
        )
        missing = [h["header"] for h in result["security_headers"] if not h["present"]]
        if missing:
            crud.create_finding(
                db,
                scan_id=scan.id,
                title=f"Missing {len(missing)} Security Header(s)",
                description=f"Headers absent on {payload.url}: {', '.join(missing)}",
                severity="LOW" if len(missing) <= 2 else "MEDIUM",
                category="security_headers",
                evidence={"missing_headers": missing},
            )
        if result["server_technologies"]:
            crud.create_finding(
                db,
                scan_id=scan.id,
                title="Server Technology Header Observed",
                description="; ".join(result["server_technologies"]),
                severity="INFO",
                category="technology_disclosure",
                evidence={"technologies": result["server_technologies"]},
            )
        crud.update_scan_status(db, scan.id, "completed" if result["http_error"] is None else "failed")
        crud.create_activity_log(
            db,
            action="web_recon.completed",
            module="web_recon",
            status="success" if result["http_error"] is None else "warning",
            details={"scan_id": scan.id, "url": payload.url, "http_status": result["http_status"]},
        )
        return {"scan_id": scan.id, "data_source": DataSource.REAL_LIVE.value, **result}
    except Exception as exc:
        crud.update_scan_status(db, scan.id, "failed")
        crud.create_activity_log(
            db,
            action="web_recon.failed",
            module="web_recon",
            status="error",
            details={"scan_id": scan.id, "error": exc.__class__.__name__},
        )
        raise


def get_recon_history(db: Session, limit: int = 20) -> list[dict[str, Any]]:
    scans = crud.list_scans(db, scan_type="web_recon", limit=limit)
    return [
        {
            "scan_id": s.id,
            "target": s.target,
            "status": s.status,
            "data_source": DataSource.REAL_LIVE.value,
            "created_at": s.created_at.isoformat(),
        }
        for s in scans
    ]

