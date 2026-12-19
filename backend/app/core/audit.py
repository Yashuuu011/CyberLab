"""Tamper-evident SHA-256 hash-chained audit logging."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import AuditLog

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    created_at_iso: str,
    actor_username: str,
    action: str,
    resource: str,
    status_code: int,
    details_json: dict[str, Any],
) -> str:
    serialized = json.dumps(
        {
            "prev_hash": prev_hash,
            "created_at": created_at_iso,
            "actor_username": actor_username,
            "action": action,
            "resource": resource,
            "status_code": status_code,
            "details": details_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    action: str,
    actor_username: str = "anonymous",
    actor_id: int | None = None,
    resource: str = "",
    method: str = "",
    path: str = "",
    status_code: int = 200,
    client_ip: str = "local",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a hash-chained audit event row to the database."""
    last_entry = db.execute(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
    ).scalar_one_or_none()
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    safe_details = details or {}

    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        created_at_iso=now_iso,
        actor_username=actor_username,
        action=action,
        resource=resource,
        status_code=status_code,
        details_json=safe_details,
    )

    row = AuditLog(
        actor_id=actor_id,
        actor_username=actor_username,
        action=action,
        resource=resource,
        method=method,
        path=path,
        status_code=status_code,
        client_ip=client_ip,
        details_json={**safe_details, "_ts": now_iso},
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Recompute every SHA-256 chain link to detect tampering or deletions."""
    entries = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    expected_prev = GENESIS_HASH

    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_entries": len(entries),
                "broken_at_id": entry.id,
                "reason": "prev_hash mismatch",
            }
        details_copy = dict(entry.details_json or {})
        ts_iso = details_copy.pop("_ts", entry.created_at.isoformat())
        recomputed = _compute_entry_hash(
            prev_hash=entry.prev_hash,
            created_at_iso=ts_iso,
            actor_username=entry.actor_username,
            action=entry.action,
            resource=entry.resource,
            status_code=entry.status_code,
            details_json=details_copy,
        )
        if recomputed != entry.entry_hash:
            return {
                "valid": False,
                "checked_entries": len(entries),
                "broken_at_id": entry.id,
                "reason": "entry_hash mismatch (row content modified)",
            }
        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "checked_entries": len(entries),
        "broken_at_id": None,
        "reason": "Audit hash chain intact",
    }

