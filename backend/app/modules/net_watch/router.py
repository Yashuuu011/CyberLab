"""API router for Module G: NetWatch — Network Traffic Analysis."""

import shutil

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.modules.net_watch import service

router = APIRouter(prefix="/api/netwatch", tags=["Module G: NetWatch"])


@router.get("/status")
def module_status() -> dict:
    return {
        "module": "net_watch",
        "code": "G",
        "status": "live_telemetry_partial",
        "engine_integrated": False,
        "tshark_available": shutil.which("tshark") is not None,
    }


@router.get("/interfaces")
def interfaces() -> dict:
    return service.list_interfaces()


@router.get("/traffic/summary")
def traffic_summary() -> dict:
    return service.get_traffic_summary()


@router.get("/alerts")
def alerts(limit: int = Query(default=25, ge=1, le=100), db: Session = Depends(get_db)) -> dict:
    return service.list_alerts(db, limit=limit)

