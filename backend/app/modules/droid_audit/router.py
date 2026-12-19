"""API router for Module D: DroidAudit — Android Security Research."""

import shutil

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.models import User
from app.core.schemas import DataSource, UserRole
from app.database import get_db
from app.dependencies import require_roles
from app.modules.droid_audit import service
from app.modules.droid_audit.schemas import ApkAnalysisRequest

router = APIRouter(prefix="/api/droidaudit", tags=["Module D: DroidAudit"])


@router.get("/status")
def module_status() -> dict:
    return {
        "module": "droid_audit",
        "code": "D",
        "status": "interface_ready",
        "engine_integrated": False,
        "adb_available": shutil.which("adb") is not None,
        "jadx_available": shutil.which("jadx") is not None,
    }


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
def analyze_apk(
    payload: ApkAnalysisRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict:
    return service.register_apk_analysis(db, payload, actor=user.username)


@router.get("/analyses")
def list_analyses(limit: int = Query(default=25, ge=1, le=100), db: Session = Depends(get_db)) -> dict:
    items = service.list_analyses(db, limit=limit)
    return {"count": len(items), "analyses": items}


@router.get("/adb/devices")
def list_adb_devices() -> dict:
    adb_bin = shutil.which("adb")
    return {
        "adb_available": adb_bin is not None,
        "data_source": DataSource.REAL_LIVE.value,
        "devices": [],
        "note": "ADB not installed on PATH." if adb_bin is None else "Read-only ADB probe queued for Phase 6.",
    }

