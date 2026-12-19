"""Phase 6 Database health and CRUD API endpoints (RBAC + Pydantic validated)."""

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core import crud
from app.core.models import User
from app.core.schemas import UserRole
from app.database import check_database_connection, get_db
from app.dependencies import require_roles

router = APIRouter(tags=["Database (Phase 6)"])


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------
class LabTargetCreate(BaseModel):
    target_name: str = Field(..., min_length=2, max_length=128)
    target_type: Literal["host", "ip", "cidr", "url", "domain", "app"]
    target_address: str = Field(..., min_length=1, max_length=255)
    authorization_status: Literal["authorized", "pending", "revoked"] = "pending"


class LabTargetStatusUpdate(BaseModel):
    authorization_status: Literal["authorized", "pending", "revoked"]


class ScanCreate(BaseModel):
    scan_type: str = Field(..., min_length=2, max_length=64)
    target: str = Field(..., min_length=1, max_length=512)
    status: Literal["queued", "running", "completed", "failed", "cancelled"] = "queued"
    lab_target_id: int | None = None


class ScanStatusUpdate(BaseModel):
    status: Literal["queued", "running", "completed", "failed", "cancelled"]


class FindingCreate(BaseModel):
    scan_id: int = Field(..., ge=1)
    title: str = Field(..., min_length=2, max_length=255)
    description: str = Field(default="", max_length=4000)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = "INFO"
    category: str = Field(default="general", min_length=2, max_length=64)
    evidence: dict[str, Any] = Field(default_factory=dict)


class ActivityLogCreate(BaseModel):
    action: str = Field(..., min_length=2, max_length=128)
    module: str = Field(..., min_length=2, max_length=64)
    status: Literal["success", "warning", "error", "blocked", "info"] = "info"
    details: dict[str, Any] = Field(default_factory=dict)


class SettingUpsert(BaseModel):
    setting_value: dict[str, Any] | str | int | bool | list[Any] | None = None


_FORBIDDEN_SETTING_MARKERS = ("secret", "password", "token", "private_key", "api_key")


# ---------------------------------------------------------------------------
# Database Health Endpoint (preserves existing GET /api/health untouched)
# ---------------------------------------------------------------------------
@router.get("/api/database/health")
def database_health(db: Session = Depends(get_db)) -> JSONResponse:
    """Run a live SELECT 1 connectivity probe and return masked engine diagnostics."""
    result = check_database_connection(db)
    code = status.HTTP_200_OK if result["status"] == "connected" else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=code, content=result)


# ---------------------------------------------------------------------------
# LabTargets Routes
# ---------------------------------------------------------------------------
@router.post("/api/db/targets", status_code=status.HTTP_201_CREATED)
def create_target(
    payload: LabTargetCreate,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    try:
        row = crud.create_lab_target(db, **payload.model_dump())
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Target address already exists.") from exc
    return _ser_target(row)


@router.get("/api/db/targets")
def get_targets(
    authorization_status: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = crud.list_lab_targets(db, authorization_status=authorization_status)
    return {"count": len(rows), "targets": [_ser_target(r) for r in rows]}


@router.patch("/api/db/targets/{target_id}")
def patch_target(
    target_id: int,
    payload: LabTargetStatusUpdate,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    row = crud.update_lab_target_status(db, target_id, payload.authorization_status)
    if row is None:
        raise HTTPException(status_code=404, detail="LabTarget not found.")
    return _ser_target(row)


@router.delete("/api/db/targets/{target_id}")
def remove_target(
    target_id: int,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    if not crud.delete_lab_target(db, target_id):
        raise HTTPException(status_code=404, detail="LabTarget not found.")
    return {"deleted": True, "id": target_id}


# ---------------------------------------------------------------------------
# Scans & Findings Routes
# ---------------------------------------------------------------------------
@router.post("/api/db/scans", status_code=status.HTTP_201_CREATED)
def create_scan_record(
    payload: ScanCreate,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict[str, Any]:
    if payload.lab_target_id is not None and crud.get_lab_target(db, payload.lab_target_id) is None:
        raise HTTPException(status_code=404, detail="Referenced lab_target_id not found.")
    row = crud.create_scan(db, **payload.model_dump())
    return _ser_scan(row)


@router.get("/api/db/scans")
def get_scans(
    status_filter: str | None = Query(default=None, alias="status"),
    scan_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = crud.list_scans(db, status=status_filter, scan_type=scan_type, limit=limit)
    return {"count": len(rows), "scans": [_ser_scan(r) for r in rows]}


@router.patch("/api/db/scans/{scan_id}")
def patch_scan(
    scan_id: int,
    payload: ScanStatusUpdate,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict[str, Any]:
    row = crud.update_scan_status(db, scan_id, payload.status)
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _ser_scan(row)


@router.delete("/api/db/scans/{scan_id}")
def remove_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    if not crud.delete_scan(db, scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True, "id": scan_id}


@router.post("/api/db/findings", status_code=status.HTTP_201_CREATED)
def create_finding_record(
    payload: FindingCreate,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict[str, Any]:
    if crud.get_scan(db, payload.scan_id) is None:
        raise HTTPException(status_code=404, detail="Parent scan_id not found.")
    row = crud.create_finding(db, **payload.model_dump())
    return _ser_finding(row)


@router.get("/api/db/findings")
def get_findings(
    scan_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = crud.list_findings(db, scan_id=scan_id, severity=severity, limit=limit)
    return {"count": len(rows), "findings": [_ser_finding(r) for r in rows]}


# ---------------------------------------------------------------------------
# ActivityLogs & Settings Routes
# ---------------------------------------------------------------------------
@router.post("/api/db/activity-logs", status_code=status.HTTP_201_CREATED)
def add_activity_log(
    payload: ActivityLogCreate,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict[str, Any]:
    row = crud.create_activity_log(db, **payload.model_dump())
    return _ser_activity(row)


@router.get("/api/db/activity-logs")
def get_activity_logs(
    module: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = crud.list_activity_logs(db, module=module, status=status_filter, limit=limit)
    return {"count": len(rows), "logs": [_ser_activity(r) for r in rows]}


@router.get("/api/db/settings")
def get_all_settings(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    rows = crud.list_settings(db)
    return {"count": len(rows), "settings": [_ser_setting(r) for r in rows]}


@router.put("/api/db/settings/{setting_key}")
def put_setting(
    setting_key: str,
    payload: SettingUpsert,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    lower_key = setting_key.strip().lower()
    if any(marker in lower_key for marker in _FORBIDDEN_SETTING_MARKERS):
        raise HTTPException(
            status_code=400,
            detail="Secrets, passwords, and API keys must be stored in .env, not the settings table.",
        )
    row = crud.upsert_setting(db, lower_key, payload.setting_value)
    return _ser_setting(row)


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------
def _ser_target(r: Any) -> dict[str, Any]:
    return {
        "id": r.id,
        "target_name": r.target_name,
        "target_type": r.target_type,
        "target_address": r.target_address,
        "authorization_status": r.authorization_status,
        "created_at": r.created_at.isoformat(),
    }


def _ser_scan(r: Any) -> dict[str, Any]:
    return {
        "id": r.id,
        "scan_type": r.scan_type,
        "target": r.target,
        "status": r.status,
        "lab_target_id": r.lab_target_id,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "completed_at": r.completed_at.isoformat() if r.completed_at else None,
        "created_at": r.created_at.isoformat(),
    }


def _ser_finding(r: Any) -> dict[str, Any]:
    return {
        "id": r.id,
        "scan_id": r.scan_id,
        "title": r.title,
        "description": r.description,
        "severity": r.severity,
        "category": r.category,
        "evidence": r.evidence,
        "created_at": r.created_at.isoformat(),
    }


def _ser_activity(r: Any) -> dict[str, Any]:
    return {
        "id": r.id,
        "action": r.action,
        "module": r.module,
        "status": r.status,
        "details": r.details,
        "created_at": r.created_at.isoformat(),
    }


def _ser_setting(r: Any) -> dict[str, Any]:
    return {
        "id": r.id,
        "setting_key": r.setting_key,
        "setting_value": r.setting_value,
        "updated_at": r.updated_at.isoformat(),
    }

