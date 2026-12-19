"""Service layer for Module A: Network Scanner (Phase 3 interface + persistence)."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import ScanResult, SecurityScan
from app.core.schemas import DataSource
from app.modules.network_scanner.schemas import NetworkScanRequest


def get_module_status() -> dict[str, Any]:
    return {
        "module": "network_scanner",
        "code": "A",
        "status": "interface_ready",
        "engine_integrated": False,
        "notes": "Scanning engine scheduled for Phase 6. POST /scans persists clearly marked DEMO_SIMULATED results.",
    }


def create_simulated_scan(db: Session, payload: NetworkScanRequest, actor: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    scan = SecurityScan(
        module="network_scanner",
        target=payload.target,
        scan_type=payload.scan_profile,
        status="completed",
        data_source=DataSource.DEMO_SIMULATED.value,
        summary=f"[SIMULATED] Queued/completed {payload.scan_profile} interface preview for {payload.target}.",
        metadata_json={"ports": payload.ports, "engine": "phase3_interface_stub"},
        created_by=actor,
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.flush()

    db.add(
        ScanResult(
            scan_id=scan.id,
            finding_type="simulated_port_preview",
            title=f"[SIMULATED] Example Open Service on {payload.target}:8000",
            severity="INFO",
            description="Simulated placeholder finding verifying scan-to-result persistence.",
            evidence_json={"port": 8000, "protocol": "tcp", "profile": payload.scan_profile},
            recommendation="Integrate real Nmap/socket engine in Phase 6.",
            data_source=DataSource.DEMO_SIMULATED.value,
        )
    )
    db.commit()
    db.refresh(scan)
    return _serialize_scan(scan)


def list_scans(db: Session, limit: int = 25) -> list[dict[str, Any]]:
    rows = db.execute(
        select(SecurityScan)
        .where(SecurityScan.module == "network_scanner")
        .order_by(SecurityScan.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return [_serialize_scan(r) for r in rows]


def get_scan_detail(db: Session, scan_id: int) -> dict[str, Any] | None:
    scan = db.execute(
        select(SecurityScan).where(
            SecurityScan.id == scan_id, SecurityScan.module == "network_scanner"
        )
    ).scalar_one_or_none()
    if scan is None:
        return None
    results = db.execute(select(ScanResult).where(ScanResult.scan_id == scan.id)).scalars().all()
    data = _serialize_scan(scan)
    data["results"] = [
        {
            "id": r.id,
            "finding_type": r.finding_type,
            "title": r.title,
            "severity": r.severity,
            "description": r.description,
            "evidence_json": r.evidence_json,
            "data_source": r.data_source,
        }
        for r in results
    ]
    return data


def _serialize_scan(scan: SecurityScan) -> dict[str, Any]:
    return {
        "id": scan.id,
        "module": scan.module,
        "target": scan.target,
        "scan_type": scan.scan_type,
        "status": scan.status,
        "data_source": scan.data_source,
        "summary": scan.summary,
        "created_by": scan.created_by,
        "created_at": scan.created_at.isoformat(),
    }

