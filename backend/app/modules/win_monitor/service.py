"""Service layer for Module E: WinMonitor (read-only psutil telemetry)."""

from typing import Any

import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import Alert
from app.core.schemas import DataSource


def get_processes(limit: int = 30) -> dict[str, Any]:
    """Return a bounded, read-only snapshot of running processes via psutil."""
    items: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "status", "memory_info"]):
        try:
            info = proc.info
            rss_mb = round((info["memory_info"].rss if info["memory_info"] else 0) / (1024 * 1024), 2)
            items.append(
                {
                    "pid": info["pid"],
                    "name": info["name"] or "unknown",
                    "status": info["status"] or "unknown",
                    "memory_mb": rss_mb,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    items.sort(key=lambda x: x["memory_mb"], reverse=True)
    return {
        "data_source": DataSource.REAL_LIVE.value,
        "count": min(len(items), limit),
        "total_observed": len(items),
        "processes": items[:limit],
    }


def get_connections(limit: int = 30) -> dict[str, Any]:
    """Return bounded read-only network socket telemetry."""
    conns: list[dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if len(conns) >= limit:
                break
            conns.append(
                {
                    "pid": c.pid,
                    "status": c.status,
                    "local": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
                    "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None,
                }
            )
    except psutil.AccessDenied:
        return {
            "data_source": DataSource.REAL_LIVE.value,
            "count": 0,
            "connections": [],
            "note": "Elevation required for full socket table.",
        }
    return {"data_source": DataSource.REAL_LIVE.value, "count": len(conns), "connections": conns}


def list_events(db: Session, limit: int = 25) -> dict[str, Any]:
    rows = db.execute(
        select(Alert)
        .where(Alert.module == "win_monitor")
        .order_by(Alert.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return {
        "count": len(rows),
        "events": [
            {
                "id": r.id,
                "title": r.title,
                "severity": r.severity,
                "status": r.status,
                "data_source": r.data_source,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }

