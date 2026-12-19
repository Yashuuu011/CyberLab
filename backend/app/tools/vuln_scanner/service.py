"""Service layer for Tool 3: Vulnerability Scanner."""

from typing import Any

from sqlalchemy.orm import Session

from app.core import crud
from app.core.schemas import DataSource
from app.tools.vuln_scanner.engine import assess_web_security
from app.tools.vuln_scanner.schemas import VulnAssessmentRequest


def run_and_store_assessment(db: Session, payload: VulnAssessmentRequest) -> dict[str, Any]:
    scan = crud.create_scan(db, scan_type="vuln_assessment", target=payload.url, status="running")
    crud.update_scan_status(db, scan.id, "running")
    try:
        result = assess_web_security(payload.url, timeout_seconds=payload.timeout_seconds)
        for item in result["findings"]:
            crud.create_finding(
                db,
                scan_id=scan.id,
                title=item["title"],
                description=f"{item['description']} Recommendation: {item['recommendation']}",
                severity=item["severity"],
                category=item["category"],
                evidence=item["evidence"],
            )
        crud.update_scan_status(db, scan.id, "completed" if result["http_error"] is None else "failed")
        crud.create_activity_log(
            db,
            action="vuln_assessment.completed",
            module="vuln_scanner",
            status="success" if result["http_error"] is None else "warning",
            details={
                "scan_id": scan.id,
                "url": payload.url,
                "findings_count": result["findings_count"],
            },
        )
        return {"scan_id": scan.id, "data_source": DataSource.REAL_LIVE.value, **result}
    except Exception as exc:
        crud.update_scan_status(db, scan.id, "failed")
        crud.create_activity_log(
            db,
            action="vuln_assessment.failed",
            module="vuln_scanner",
            status="error",
            details={"scan_id": scan.id, "error": exc.__class__.__name__},
        )
        raise


def get_assessment_history(db: Session, limit: int = 20) -> list[dict[str, Any]]:
    scans = crud.list_scans(db, scan_type="vuln_assessment", limit=limit)
    out = []
    for s in scans:
        count = len(crud.list_findings(db, scan_id=s.id, limit=200))
        out.append(
            {
                "scan_id": s.id,
                "target": s.target,
                "status": s.status,
                "findings_count": count,
                "data_source": DataSource.REAL_LIVE.value,
                "created_at": s.created_at.isoformat(),
            }
        )
    return out

