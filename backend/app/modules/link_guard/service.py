"""Service layer for Module C: LinkGuard (Phase 3 static interface)."""

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import SecurityScan
from app.core.schemas import DataSource
from app.modules.link_guard.schemas import LinkGuardRequest


def analyze_url_preview(db: Session, payload: LinkGuardRequest, actor: str) -> dict[str, Any]:
    parsed = urlparse(payload.url)
    indicators: list[str] = []
    if parsed.scheme == "http":
        indicators.append("Insecure HTTP scheme (no TLS)")
    if "@" in payload.url:
        indicators.append("Contains '@' userinfo obfuscation character")
    if len(payload.url) > 100:
        indicators.append("Unusually long URL")

    now = datetime.now(timezone.utc)
    scan = SecurityScan(
        module="link_guard",
        target=payload.url,
        scan_type="url_phishing_preview",
        status="completed",
        data_source=DataSource.DEMO_SIMULATED.value,
        summary=f"[SIMULATED] Static URL preview completed for host {parsed.hostname}.",
        metadata_json={"host": parsed.hostname, "indicators": indicators, "simulated_risk_score": min(100, len(indicators) * 25)},
        created_by=actor,
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return {
        "id": scan.id,
        "url": payload.url,
        "host": parsed.hostname,
        "risk_score": scan.metadata_json["simulated_risk_score"],
        "indicators": indicators,
        "data_source": DataSource.DEMO_SIMULATED.value,
        "note": "Full domain/homoglyph/redirect engine scheduled for Phase 6.",
    }


def list_history(db: Session, limit: int = 25) -> list[dict[str, Any]]:
    rows = db.execute(
        select(SecurityScan)
        .where(SecurityScan.module == "link_guard")
        .order_by(SecurityScan.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        {
            "id": r.id,
            "target": r.target,
            "summary": r.summary,
            "metadata_json": r.metadata_json,
            "data_source": r.data_source,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]

