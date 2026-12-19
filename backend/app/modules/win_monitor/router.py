"""API router for Module E: WinMonitor — Windows Endpoint Security."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.models import User
from app.core.schemas import UserRole
from app.database import get_db
from app.dependencies import require_roles
from app.modules.win_monitor import service

router = APIRouter(prefix="/api/winmonitor", tags=["Module E: WinMonitor"])


@router.get("/status")
def module_status() -> dict:
    return {
        "module": "win_monitor",
        "code": "E",
        "status": "live_telemetry_partial",
        "engine_integrated": False,
        "notes": "Read-only psutil telemetry live; Sysmon/Event Log correlation scheduled for Phase 6.",
    }


@router.get("/processes")
def processes(
    limit: int = Query(default=25, ge=1, le=100),
    _user: User = Depends(require_roles(UserRole.VIEWER, UserRole.ANALYST, UserRole.ADMIN)),
) -> dict:
    return service.get_processes(limit=limit)


@router.get("/connections")
def connections(
    limit: int = Query(default=25, ge=1, le=100),
    _user: User = Depends(require_roles(UserRole.VIEWER, UserRole.ANALYST, UserRole.ADMIN)),
) -> dict:
    return service.get_connections(limit=limit)


@router.get("/events")
def events(limit: int = Query(default=25, ge=1, le=100), db: Session = Depends(get_db)) -> dict:
    return service.list_events(db, limit=limit)

