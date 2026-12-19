"""Service layer connecting Network Scanner engine to Phase 6 SQLAlchemy tables."""

from typing import Any

from sqlalchemy.orm import Session

from app.core import crud
from app.core.schemas import DataSource
from app.tools.network_scanner.engine import discover_hosts, validate_private_ipv4_target
from app.tools.network_scanner.schemas import NetworkDiscoveryRequest


def run_and_store_discovery(db: Session, payload: NetworkDiscoveryRequest) -> dict[str, Any]:
    # Fail fast before writing a scan row if subnet is public or oversized
    try:
        validate_private_ipv4_target(payload.subnet)
    except ValueError as exc:
        crud.create_activity_log(
            db,
            action="network_discovery.blocked",
            module="network_scanner",
            status="blocked",
            details={"subnet": payload.subnet, "reason": str(exc)},
        )
        raise

    scan = crud.create_scan(
        db,
        scan_type="network_discovery",
        target=payload.subnet.strip(),
        status="running",
    )
    crud.update_scan_status(db, scan.id, "running")

    try:
        report = discover_hosts(
            payload.subnet,
            probe_ports=payload.probe_ports,
            timeout_seconds=payload.timeout_seconds,
            max_hosts=payload.max_hosts,
        )
        for host in report["hosts"]:
            port_text = ", ".join(str(p) for p in host["open_ports"]) or "none probed open"
            crud.create_finding(
                db,
                scan_id=scan.id,
                title=f"Active Host Discovered: {host['ip']}",
                description=(
                    f"Hostname: {host['hostname'] or 'unknown'} | "
                    f"MAC: {host['mac_address'] or 'unavailable'} | "
                    f"Open ports: {port_text}"
                ),
                severity="INFO",
                category="host_discovery",
                evidence=host,
            )

        updated = crud.update_scan_status(db, scan.id, "completed")
        crud.create_activity_log(
            db,
            action="network_discovery.completed",
            module="network_scanner",
            status="success",
            details={
                "scan_id": scan.id,
                "subnet": report["subnet"],
                "active_hosts": report["active_host_count"],
                "hosts_checked": report["hosts_checked"],
            },
        )
        return {
            "scan_id": scan.id,
            **report,
            "status": updated.status if updated else "completed",
            "data_source": DataSource.REAL_LIVE.value,
            "started_at": (updated.started_at or scan.created_at).isoformat() if updated else scan.created_at.isoformat(),
            "completed_at": (updated.completed_at or scan.created_at).isoformat() if updated else scan.created_at.isoformat(),
        }
    except Exception as exc:
        crud.update_scan_status(db, scan.id, "failed")
        crud.create_activity_log(
            db,
            action="network_discovery.failed",
            module="network_scanner",
            status="error",
            details={"scan_id": scan.id, "error": exc.__class__.__name__, "message": str(exc)},
        )
        raise


def get_discovery_history(db: Session, limit: int = 20) -> list[dict[str, Any]]:
    scans = crud.list_scans(db, scan_type="network_discovery", limit=limit)
    out = []
    for s in scans:
        findings = crud.list_findings(db, scan_id=s.id, limit=254)
        out.append(
            {
                "scan_id": s.id,
                "target": s.target,
                "status": s.status,
                "active_host_count": len(findings),
                "data_source": DataSource.REAL_LIVE.value,
                "created_at": s.created_at.isoformat(),
                "completed_at": s.completed_at.isoformat() if s.completed_at else None,
            }
        )
    return out

