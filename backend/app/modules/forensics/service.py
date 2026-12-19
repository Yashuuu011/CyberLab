"""Service layer for Module H: Digital Forensics."""

import hmac
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import AuditLog
from app.core.schemas import DataSource
from app.modules.forensics.schemas import HashVerifyRequest


def verify_hash_pair(payload: HashVerifyRequest) -> dict[str, Any]:
    """Constant-time SHA-256 comparison for forensic integrity verification."""
    match = hmac.compare_digest(payload.expected_sha256.lower(), payload.actual_sha256.lower())
    return {
        "label": payload.label,
        "algorithm": "SHA-256",
        "integrity_verified": match,
        "data_source": DataSource.REAL_LIVE.value,
    }


def get_timeline(db: Session, limit: int = 30) -> dict[str, Any]:
    """Return chronological audit timeline entries as a foundation for forensic timelines."""
    rows = db.execute(
        select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)
    ).scalars().all()
    return {
        "data_source": DataSource.REAL_LIVE.value,
        "count": len(rows),
        "timeline": [
            {
                "id": r.id,
                "timestamp": r.created_at.isoformat(),
                "actor": r.actor_username,
                "action": r.action,
                "resource": r.resource,
                "status_code": r.status_code,
            }
            for r in rows
        ],
    }

