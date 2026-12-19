"""Core platform endpoints: health, system info, modules, overview, alerts, scopes, audit."""

import platform
import time
from datetime import datetime, timezone
from typing import Any

import psutil
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.audit import record_audit_event, verify_audit_chain
from app.core.models import (
    Alert,
    AuditLog,
    AuthorizedTarget,
    ModuleConfig,
    Report,
    ScanResult,
    SecurityScan,
    User,
)
from app.core.schemas import AlertStatus, DataSource, UserRole
from app.core.tool_probe import probe_external_tools
from app.database import get_db
from app.dependencies import get_current_user, require_roles

APP_START_TIME = time.monotonic()
PLATFORM_LABEL = f"{platform.system()} {platform.release()}"

router = APIRouter(tags=["System & Core"])


class ModuleConfigUpdate(BaseModel):
    enabled: bool | None = None
    config_json: dict[str, Any] | None = None


class AuthorizedTargetCreate(BaseModel):
    target: str = Field(..., min_length=1, max_length=255)
    target_type: str = Field(default="host", pattern=r"^(host|ip|cidr|domain)$")
    description: str = Field(default="", max_length=255)
    owner: str = Field(default="local-lab", max_length=128)


class AlertCreate(BaseModel):
    module: str = Field(default="manual", min_length=2, max_length=64)
    title: str = Field(..., min_length=3, max_length=255)
    severity: str = Field(default="MEDIUM", pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$")
    target: str | None = Field(default=None, max_length=255)
    description: str = Field(default="", max_length=2000)


def _build_health_payload(db: Session) -> dict[str, Any]:
    settings = get_settings()
    mem = psutil.virtual_memory()
    proc = psutil.Process()

    db_status = "connected"
    try:
        db.execute(select(1))
    except Exception:
        db_status = "error"

    return {
        "status": "ok" if db_status == "connected" else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "phase": "Phase 3 - Backend Development",
        "data_source": DataSource.REAL_LIVE.value,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "uptime_seconds": round(time.monotonic() - APP_START_TIME, 2),
        "database": {
            "engine": settings.database_engine,
            "status": db_status,
        },
        "runtime": {
            "python_version": platform.python_version(),
            "platform": PLATFORM_LABEL,
            "process_rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
        },
        "host_resources": {
            "ram_total_gb": round(mem.total / (1024**3), 2),
            "ram_used_gb": round(mem.used / (1024**3), 2),
            "ram_available_gb": round(mem.available / (1024**3), 2),
            "ram_percent": mem.percent,
            "cpu_percent": psutil.cpu_percent(interval=None),
        },
        "config": {
            "strict_scope_enforcement": settings.strict_scope_enforcement,
            "max_workers": settings.max_workers,
            "database_engine": settings.database_engine,
        },
    }


@router.get("/api/health")
def api_health(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Primary Phase 3 health check including live DB connectivity and RAM telemetry."""
    return _build_health_payload(db)


@router.get("/api/v1/system/health", include_in_schema=False)
def legacy_v1_health(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Backward-compatible alias for the existing Phase 2 React frontend."""
    return _build_health_payload(db)


@router.get("/api/system/info")
def system_info(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Return runtime environment, resource limits, and optional external tool readiness."""
    settings = get_settings()
    module_count = db.execute(select(func.count(ModuleConfig.id))).scalar_one()
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "data_source": DataSource.REAL_LIVE.value,
        "runtime": {
            "python_version": platform.python_version(),
            "platform": PLATFORM_LABEL,
            "cpu_count": psutil.cpu_count(logical=True),
            "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        },
        "database_engine": settings.database_engine,
        "registered_modules": module_count,
        "security_controls": {
            "password_hashing": "Argon2id",
            "auth_mechanism": "JWT (HS256)",
            "rbac_roles": [r.value for r in UserRole],
            "rate_limiting": settings.rate_limit_enabled,
            "strict_scope_enforcement": settings.strict_scope_enforcement,
            "audit_hash_chain": "SHA-256",
        },
        "resource_caps": {
            "max_workers": settings.max_workers,
            "max_sample_size_mb": settings.max_sample_size_mb,
            "max_pcap_size_mb": settings.max_pcap_size_mb,
            "max_apk_size_mb": settings.max_apk_size_mb,
            "netwatch_buffer_size": settings.netwatch_buffer_size,
        },
        "external_tools": probe_external_tools(),
    }


@router.get("/api/modules")
def list_modules(db: Session = Depends(get_db)) -> dict[str, Any]:
    """List all 9 registered CyberLab modules and their persistent configuration."""
    modules = db.execute(select(ModuleConfig).order_by(ModuleConfig.id.asc())).scalars().all()
    return {
        "data_source": DataSource.REAL_LIVE.value,
        "count": len(modules),
        "modules": [
            {
                "id": m.id,
                "module_key": m.module_key,
                "code": m.code,
                "display_name": m.display_name,
                "category": m.category,
                "description": m.description,
                "enabled": m.enabled,
                "mode": m.mode,
                "route_prefix": m.route_prefix,
                "config_json": m.config_json,
                "updated_by": m.updated_by,
                "updated_at": m.updated_at.isoformat() if m.updated_at else None,
            }
            for m in modules
        ],
    }


@router.patch("/api/modules/{module_key}")
def update_module_config(
    module_key: str,
    payload: ModuleConfigUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    """Enable/disable or update config JSON for a module (Admin only)."""
    mod = db.execute(
        select(ModuleConfig).where(ModuleConfig.module_key == module_key)
    ).scalar_one_or_none()
    if mod is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Module not found.")

    if payload.enabled is not None:
        mod.enabled = payload.enabled
    if payload.config_json is not None:
        mod.config_json = payload.config_json
    mod.updated_by = admin.username
    db.commit()
    db.refresh(mod)

    record_audit_event(
        db,
        action="module.config_updated",
        actor_id=admin.id,
        actor_username=admin.username,
        resource=f"module:{module_key}",
        method="PATCH",
        path=request.url.path,
        status_code=200,
        client_ip=request.client.host if request.client else "local",
        details={"enabled": mod.enabled},
    )
    return {
        "module_key": mod.module_key,
        "enabled": mod.enabled,
        "config_json": mod.config_json,
        "updated_by": mod.updated_by,
    }


@router.get("/api/dashboard/overview")
def dashboard_overview(
    include_simulated: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Aggregated SOC overview metrics with explicit data provenance counts."""
    scan_q = select(SecurityScan)
    alert_q = select(Alert)
    finding_q = select(ScanResult)
    report_q = select(Report)
    if not include_simulated:
        scan_q = scan_q.where(SecurityScan.data_source != DataSource.DEMO_SIMULATED.value)
        alert_q = alert_q.where(Alert.data_source != DataSource.DEMO_SIMULATED.value)
        finding_q = finding_q.where(ScanResult.data_source != DataSource.DEMO_SIMULATED.value)
        report_q = report_q.where(Report.data_source != DataSource.DEMO_SIMULATED.value)

    scans = db.execute(scan_q).scalars().all()
    alerts = db.execute(alert_q.order_by(Alert.created_at.desc())).scalars().all()
    findings = db.execute(finding_q).scalars().all()
    reports = db.execute(report_q).scalars().all()

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for alert in alerts:
        sev = alert.severity.upper()
        if sev in severity_counts:
            severity_counts[sev] += 1

    has_simulated = any(
        item.data_source == DataSource.DEMO_SIMULATED.value
        for item in [*scans, *alerts, *findings, *reports]
    )

    mem = psutil.virtual_memory()
    return {
        "data_source": DataSource.DEMO_SIMULATED.value if has_simulated else DataSource.REAL_LIVE.value,
        "contains_simulated_data": has_simulated,
        "kpis": {
            "total_scans": len(scans),
            "total_findings": len(findings),
            "open_alerts": sum(1 for a in alerts if a.status == AlertStatus.OPEN.value),
            "total_alerts": len(alerts),
            "total_reports": len(reports),
            "enabled_modules": db.execute(
                select(func.count(ModuleConfig.id)).where(ModuleConfig.enabled.is_(True))
            ).scalar_one(),
            "host_ram_percent": mem.percent,
        },
        "severity_breakdown": severity_counts,
        "recent_alerts": [
            {
                "id": a.id,
                "module": a.module,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "data_source": a.data_source,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts[:5]
        ],
    }


@router.get("/api/alerts")
def list_alerts(
    module: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Query unified security alerts with filtering."""
    stmt = select(Alert).order_by(Alert.created_at.desc()).limit(limit)
    if module:
        stmt = stmt.where(Alert.module == module)
    if severity:
        stmt = stmt.where(Alert.severity == severity.upper())
    if status_filter:
        stmt = stmt.where(Alert.status == status_filter.lower())
    rows = db.execute(stmt).scalars().all()
    return {
        "count": len(rows),
        "alerts": [
            {
                "id": a.id,
                "module": a.module,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "source_ip": a.source_ip,
                "target": a.target,
                "description": a.description,
                "data_source": a.data_source,
                "acknowledged_by": a.acknowledged_by,
                "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ],
    }


@router.post("/api/alerts", status_code=status.HTTP_201_CREATED)
def create_alert(
    payload: AlertCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict[str, Any]:
    """Create a custom analyst alert / research note in the live database."""
    row = Alert(
        module=payload.module.strip().lower(),
        title=payload.title.strip(),
        severity=payload.severity.upper(),
        status=AlertStatus.OPEN.value,
        target=payload.target.strip() if payload.target else None,
        description=payload.description.strip(),
        data_source=DataSource.REAL_LIVE.value,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    record_audit_event(
        db,
        action="alert.created",
        actor_id=user.id,
        actor_username=user.username,
        resource=f"alert:{row.id}",
        method="POST",
        path=request.url.path,
        status_code=201,
        client_ip=request.client.host if request.client else "local",
    )
    return {
        "id": row.id,
        "module": row.module,
        "title": row.title,
        "severity": row.severity,
        "status": row.status,
        "target": row.target,
        "description": row.description,
        "data_source": row.data_source,
        "created_at": row.created_at.isoformat(),
    }


@router.delete("/api/alerts/{alert_id}")
def delete_alert(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict[str, Any]:
    """Delete an alert from the live database (Analyst/Admin only)."""
    row = db.execute(select(Alert).where(Alert.id == alert_id)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    db.delete(row)
    db.commit()
    record_audit_event(
        db,
        action="alert.deleted",
        actor_id=user.id,
        actor_username=user.username,
        resource=f"alert:{alert_id}",
        method="DELETE",
        path=request.url.path,
        status_code=200,
        client_ip=request.client.host if request.client else "local",
    )
    return {"deleted": True, "id": alert_id}


@router.post("/api/alerts/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict[str, Any]:
    """Acknowledge an open alert (Analyst/Admin only)."""
    alert = db.execute(select(Alert).where(Alert.id == alert_id)).scalar_one_or_none()
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    alert.status = AlertStatus.ACKNOWLEDGED.value
    alert.acknowledged_by = user.username
    alert.acknowledged_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert)
    record_audit_event(
        db,
        action="alert.acknowledged",
        actor_id=user.id,
        actor_username=user.username,
        resource=f"alert:{alert.id}",
        method="POST",
        path=request.url.path,
        status_code=200,
        client_ip=request.client.host if request.client else "local",
    )
    return {"id": alert.id, "status": alert.status, "acknowledged_by": alert.acknowledged_by}


@router.get("/api/scopes/targets")
def list_authorized_targets(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List authorized scanning scope targets (authenticated users)."""
    rows = db.execute(select(AuthorizedTarget).order_by(AuthorizedTarget.id.asc())).scalars().all()
    return {
        "count": len(rows),
        "targets": [
            {
                "id": t.id,
                "target": t.target,
                "target_type": t.target_type,
                "description": t.description,
                "owner": t.owner,
                "is_active": t.is_active,
                "created_by": t.created_by,
            }
            for t in rows
        ],
    }


@router.post("/api/scopes/targets", status_code=status.HTTP_201_CREATED)
def add_authorized_target(
    payload: AuthorizedTargetCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    """Register a new authorized testing target (Admin only)."""
    normalized = payload.target.strip().lower()
    exists = db.execute(
        select(AuthorizedTarget).where(AuthorizedTarget.target == normalized)
    ).scalar_one_or_none()
    if exists is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Target already exists.")

    row = AuthorizedTarget(
        target=normalized,
        target_type=payload.target_type,
        description=payload.description,
        owner=payload.owner,
        is_active=True,
        created_by=admin.username,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    record_audit_event(
        db,
        action="scope.target_added",
        actor_id=admin.id,
        actor_username=admin.username,
        resource=f"target:{row.target}",
        method="POST",
        path=request.url.path,
        status_code=201,
        client_ip=request.client.host if request.client else "local",
    )
    return {"id": row.id, "target": row.target, "target_type": row.target_type, "owner": row.owner}


@router.delete("/api/scopes/targets/{target_id}")
def delete_authorized_target(
    target_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    """Remove an authorized testing target (Admin only)."""
    row = db.execute(
        select(AuthorizedTarget).where(AuthorizedTarget.id == target_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    target_name = row.target
    db.delete(row)
    db.commit()
    record_audit_event(
        db,
        action="scope.target_deleted",
        actor_id=admin.id,
        actor_username=admin.username,
        resource=f"target:{target_name}",
        method="DELETE",
        path=request.url.path,
        status_code=200,
        client_ip=request.client.host if request.client else "local",
    )
    return {"deleted": True, "id": target_id}


@router.get("/api/audit/logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    """View hash-chained audit trail (Admin only)."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).scalars().all()
    return {
        "count": len(rows),
        "logs": [
            {
                "id": r.id,
                "actor_username": r.actor_username,
                "action": r.action,
                "resource": r.resource,
                "status_code": r.status_code,
                "client_ip": r.client_ip,
                "prev_hash": r.prev_hash[:12] + "...",
                "entry_hash": r.entry_hash[:12] + "...",
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.get("/api/audit/verify-chain")
def check_audit_chain(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict[str, Any]:
    """Verify SHA-256 tamper-evidence across the entire audit_logs table (Admin only)."""
    return verify_audit_chain(db)

