"""Service layer for Module G: NetWatch (read-only interface list + simulated stats)."""

from typing import Any

import psutil
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.models import Alert
from app.core.schemas import DataSource


def list_interfaces() -> dict[str, Any]:
    """List local network interfaces via psutil (read-only, zero capture)."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    interfaces = [
        {
            "name": name,
            "is_up": bool(stats[name].isup) if name in stats else False,
            "speed_mbps": stats[name].speed if name in stats else 0,
            "addresses": [a.address for a in addr_list if a.address],
        }
        for name, addr_list in addrs.items()
    ]
    return {"data_source": DataSource.REAL_LIVE.value, "count": len(interfaces), "interfaces": interfaces}


def get_traffic_summary() -> dict[str, Any]:
    return {
        "data_source": DataSource.DEMO_SIMULATED.value,
        "protocols": {"TCP": 62, "UDP": 24, "DNS": 11, "ICMP": 3},
        "note": "Simulated protocol distribution preview until PCAP/Scapy engine is enabled in Phase 6.",
    }


def list_alerts(db: Session, limit: int = 25) -> dict[str, Any]:
    rows = db.execute(
        select(Alert)
        .where(Alert.module == "net_watch")
        .order_by(Alert.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return {
        "count": len(rows),
        "alerts": [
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

