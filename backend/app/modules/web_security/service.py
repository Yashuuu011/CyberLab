"""Service layer for Module B: Web Security Analyzer (Phase 3 interface)."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import SecurityScan
from app.core.schemas import DataSource
from app.modules.web_security.schemas import WebAnalysisRequest

OWASP_LABS = [
    {"id": "A01", "name": "Broken Access Control", "difficulty": "Beginner", "status": "planned"},
    {"id": "A02", "name": "Cryptographic Failures", "difficulty": "Beginner", "status": "planned"},
    {"id": "A03", "name": "Injection", "difficulty": "Intermediate", "status": "planned"},
    {"id": "A05", "name": "Security Misconfiguration", "difficulty": "Beginner", "status": "planned"},
    {"id": "A07", "name": "Identification and Authentication Failures", "difficulty": "Intermediate", "status": "planned"},
]


def create_analysis(db: Session, payload: WebAnalysisRequest, actor: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    scan = SecurityScan(
        module="web_security",
        target=payload.url,
        scan_type="header_tls_preview",
        status="completed",
        data_source=DataSource.DEMO_SIMULATED.value,
        summary=f"[SIMULATED] WebSec interface audit stub for {payload.url}.",
        metadata_json={"check_headers": payload.check_headers, "check_tls": payload.check_tls},
        created_by=actor,
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return {
        "id": scan.id,
        "module": scan.module,
        "target": scan.target,
        "status": scan.status,
        "data_source": scan.data_source,
        "summary": scan.summary,
        "created_at": scan.created_at.isoformat(),
    }


def list_scans(db: Session, limit: int = 25) -> list[dict[str, Any]]:
    rows = db.execute(
        select(SecurityScan)
        .where(SecurityScan.module == "web_security")
        .order_by(SecurityScan.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        {
            "id": r.id,
            "target": r.target,
            "status": r.status,
            "data_source": r.data_source,
            "summary": r.summary,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]

