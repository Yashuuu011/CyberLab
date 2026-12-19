"""API router for Module A: Network Scanner (NetRecon)."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.audit import record_audit_event
from app.core.authorization import is_target_authorized
from app.core.models import User
from app.core.schemas import DataSource, UserRole
from app.database import get_db
from app.dependencies import require_roles
from app.modules.network_scanner import service
from app.modules.network_scanner.schemas import NetworkScanRequest

router = APIRouter(prefix="/api/network", tags=["Module A: Network Scanner"])


@router.get("/status")
def module_status() -> dict:
    return service.get_module_status()


@router.post("/scans", status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: NetworkScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict:
    """Create a network scan (enforces authorized_targets allowlist)."""
    if get_settings().strict_scope_enforcement:
        allowed, reason = is_target_authorized(db, payload.target)
        if not allowed:
            record_audit_event(
                db,
                action="scope.scan_blocked",
                actor_id=user.id,
                actor_username=user.username,
                resource=f"network:{payload.target}",
                method="POST",
                path=request.url.path,
                status_code=403,
                client_ip=request.client.host if request.client else "local",
                details={"reason": reason},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    scan = service.create_simulated_scan(db, payload, actor=user.username)
    record_audit_event(
        db,
        action="network.scan_created",
        actor_id=user.id,
        actor_username=user.username,
        resource=f"scan:{scan['id']}",
        method="POST",
        path=request.url.path,
        status_code=201,
        client_ip=request.client.host if request.client else "local",
        details={"target": payload.target, "data_source": scan["data_source"]},
    )
    return scan


@router.get("/scans")
def list_scans(
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict:
    scans = service.list_scans(db, limit=limit)
    return {"count": len(scans), "scans": scans}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = service.get_scan_detail(db, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return scan


@router.get("/assets")
def list_assets() -> dict:
    return {
        "data_source": DataSource.DEMO_SIMULATED.value,
        "count": 1,
        "assets": [
            {
                "host": "127.0.0.1",
                "hostname": "localhost",
                "os_guess": "Windows 10 (local host)",
                "open_ports": [8000],
                "data_source": DataSource.DEMO_SIMULATED.value,
            }
        ],
    }

