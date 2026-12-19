"""Phase 8 Unified API router integrating all 5 modules, scan lifecycle & reporting."""

import json
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.authorization import is_target_authorized
from app.core.module_registry import MODULE_REGISTRY, validate_module_target
from app.core.reporting import (
    build_consolidated_report,
    build_scan_report,
    render_report_html,
)
from app.core.scan_manager import (
    DuplicateScanError,
    find_scan_by_ref,
    get_module_statuses,
    get_unified_dashboard_stats,
    list_unified_scans,
    scan_manager,
    serialize_unified_scan,
)
from app.core.unified import UnifiedScanLaunchRequest
from app.database import get_db
from app.dependencies import enforce_rate_limit
from app.tools.file_analyzer.service import save_quarantined_upload
from app.tools.traffic_analyzer.service import save_pcap_upload

router = APIRouter(prefix="/api/unified", tags=["Phase 8: Unified Platform"])


@router.get("/modules")
def unified_modules(db: Session = Depends(get_db)) -> dict:
    """List all 5 integrated modules with live operational status and scan counts."""
    mods = get_module_statuses(db)
    return {"data_source": "REAL_LIVE", "count": len(mods), "modules": mods}


@router.get("/dashboard")
def unified_dashboard(db: Session = Depends(get_db)) -> dict:
    """100% live DB-backed dashboard aggregates (zero fabricated numbers)."""
    return get_unified_dashboard_stats(db)


@router.post(
    "/scans",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(enforce_rate_limit(bucket="unified_scan"))],
)
def launch_unified_scan(
    payload: UnifiedScanLaunchRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Queue a background scan via the centralized ScanManager."""
    desc = MODULE_REGISTRY[payload.module_name]
    try:
        validate_module_target(payload.module_name, payload.target)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if desc.requires_scope_allowlist and get_settings().strict_scope_enforcement:
        allowed, reason = is_target_authorized(db, payload.target)
        if not allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    try:
        return scan_manager.submit_scan(
            db,
            module_name=payload.module_name,
            target=payload.target,
            options=payload.options,
        )
    except DuplicateScanError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post(
    "/scans/upload",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(enforce_rate_limit(bucket="unified_upload"))],
)
def launch_unified_upload_scan(
    module_name: Literal["file_analyzer", "traffic_analyzer"] = Form(...),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict:
    """Quarantine/validate an uploaded artifact and enqueue static analysis via ScanManager."""
    settings = get_settings()
    try:
        if module_name == "file_analyzer":
            path, safe_name = save_quarantined_upload(
                file, max_bytes=settings.max_sample_size_mb * 1024 * 1024
            )
        else:
            path, safe_name = save_pcap_upload(
                file, max_bytes=settings.max_pcap_size_mb * 1024 * 1024
            )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    try:
        return scan_manager.submit_scan(
            db,
            module_name=module_name,
            target=safe_name,
            options={"file_path": str(path)},
        )
    except DuplicateScanError as exc:
        path.unlink(missing_ok=True)
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("/scans")
def list_scans(
    module_name: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    q: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    items = list_unified_scans(
        db,
        module_name=module_name,
        status_filter=status_filter,
        query=q,
        limit=limit,
    )
    return {"data_source": "REAL_LIVE", "count": len(items), "scans": items}


@router.get("/scans/{scan_ref}")
def get_scan(scan_ref: str, db: Session = Depends(get_db)) -> dict:
    scan = find_scan_by_ref(db, scan_ref)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return serialize_unified_scan(db, scan, include_findings=True)


@router.post("/scans/{scan_ref}/cancel")
def cancel_scan(scan_ref: str, db: Session = Depends(get_db)) -> dict:
    result = scan_manager.cancel_scan(db, scan_ref)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return result


@router.delete("/scans/{scan_ref}")
def delete_scan_record(scan_ref: str, db: Session = Depends(get_db)) -> dict:
    """Delete a completed/failed/cancelled scan and its cascaded findings."""
    scan = find_scan_by_ref(db, scan_ref)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    if scan.status in ("queued", "running"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cancel the active scan before deleting it.",
        )
    scan_id = scan.scan_uid or str(scan.id)
    db.delete(scan)
    db.commit()
    return {"deleted": True, "scan_id": scan_id}


@router.get("/reports/scan/{scan_ref}")
def get_scan_report(
    scan_ref: str,
    format: Literal["json", "html"] = Query(default="json"),
    download: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    report = build_scan_report(db, scan_ref)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    filename = f"cyberlab_scan_{report['scan']['db_id']}.{format}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'} if download else {}
    if format == "html":
        return HTMLResponse(content=render_report_html(report), headers=headers)
    if download:
        return JSONResponse(content=json.loads(json.dumps(report)), headers=headers)
    return report


@router.get("/reports/consolidated")
def get_consolidated_report(
    module_name: str | None = Query(default=None),
    format: Literal["json", "html"] = Query(default="json"),
    download: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    report = build_consolidated_report(db, module_name=module_name, limit=limit)
    filename = f"cyberlab_consolidated_report.{format}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'} if download else {}
    if format == "html":
        return HTMLResponse(content=render_report_html(report), headers=headers)
    return JSONResponse(content=report, headers=headers)

