"""Centralized background scan manager with concurrency caps, timeouts & cancellation."""

import logging
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.core import crud
from app.core.lab_models import ActivityLog, Finding, Scan
from app.core.module_registry import (
    MODULE_REGISTRY,
    resolve_module_name,
)
from app.core.unified import (
    SEVERITY_ORDER,
    empty_severity_distribution,
    normalize_severity_db,
    to_display_severity,
)
from app.database import SessionLocal

logger = logging.getLogger("cyberlab.scan_manager")


class DuplicateScanError(RuntimeError):
    """Raised when an identical (module_name, target) scan is already queued or running."""


class ScanManager:
    """Bounded background orchestrator tuned for 8 GB RAM hosts."""

    def __init__(self, max_workers: int = 2, task_timeout_seconds: int = 60) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max(1, max_workers), thread_name_prefix="cyberlab-scan")
        self._timeout = task_timeout_seconds
        self._lock = threading.Lock()
        self._active_keys: dict[tuple[str, str], str] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._futures: dict[str, Future[None]] = {}

    def submit_scan(
        self,
        db: Session,
        *,
        module_name: str,
        target: str,
        options: dict[str, Any] | None = None,
        session_factory: sessionmaker[Session] = SessionLocal,
        run_sync: bool = False,
    ) -> dict[str, Any]:
        """Register a unique scan, enforce deduplication, and execute in background (or sync for tests)."""
        if module_name not in MODULE_REGISTRY:
            raise ValueError(f"Unknown module '{module_name}'.")
        desc = MODULE_REGISTRY[module_name]
        norm_target = target.strip()
        dedup_key = (module_name, norm_target.lower())

        with self._lock:
            if dedup_key in self._active_keys:
                existing_uid = self._active_keys[dedup_key]
                raise DuplicateScanError(
                    f"Scan already active for {module_name} on '{norm_target}' (scan_id={existing_uid})."
                )
            # Also check DB for persisted queued/running duplicates
            db_dup = db.execute(
                select(Scan).where(
                    or_(Scan.module_name == module_name, Scan.scan_type == desc.scan_type),
                    func.lower(Scan.target) == norm_target.lower(),
                    Scan.status.in_(("queued", "running")),
                )
            ).scalar_one_or_none()
            if db_dup is not None:
                raise DuplicateScanError(
                    f"Scan already active for {module_name} on '{norm_target}' (scan_id={db_dup.scan_uid or db_dup.id})."
                )

            scan_uid = str(uuid.uuid4())
            cancel_event = threading.Event()
            self._active_keys[dedup_key] = scan_uid
            self._cancel_events[scan_uid] = cancel_event

        scan_row = crud.create_scan(
            db,
            scan_uid=scan_uid,
            scan_type=desc.scan_type,
            module_name=module_name,
            target=norm_target,
            status="queued",
            summary={"queued": True},
        )
        crud.create_activity_log(
            db,
            action="scan.queued",
            module=module_name,
            status="info",
            details={"scan_id": scan_uid, "db_id": scan_row.id, "target": norm_target},
        )

        if run_sync:
            self._execute_task(
                scan_db_id=scan_row.id,
                scan_uid=scan_uid,
                module_name=module_name,
                target=norm_target,
                options=options or {},
                dedup_key=dedup_key,
                cancel_event=cancel_event,
                session_factory=session_factory,
            )
            db.expire_all()
            refreshed = crud.get_scan(db, scan_row.id)
            return serialize_unified_scan(db, refreshed or scan_row)

        future = self._executor.submit(
            self._execute_with_timeout,
            scan_db_id=scan_row.id,
            scan_uid=scan_uid,
            module_name=module_name,
            target=norm_target,
            options=options or {},
            dedup_key=dedup_key,
            cancel_event=cancel_event,
            session_factory=session_factory,
        )
        with self._lock:
            self._futures[scan_uid] = future

        return serialize_unified_scan(db, scan_row)

    def _execute_with_timeout(
        self,
        *,
        scan_db_id: int,
        scan_uid: str,
        module_name: str,
        target: str,
        options: dict[str, Any],
        dedup_key: tuple[str, str],
        cancel_event: threading.Event,
        session_factory: sessionmaker[Session],
    ) -> None:
        inner = ThreadPoolExecutor(max_workers=1)
        try:
            fut = inner.submit(
                self._execute_task,
                scan_db_id=scan_db_id,
                scan_uid=scan_uid,
                module_name=module_name,
                target=target,
                options=options,
                dedup_key=dedup_key,
                cancel_event=cancel_event,
                session_factory=session_factory,
            )
            fut.result(timeout=self._timeout)
        except FuturesTimeoutError:
            cancel_event.set()
            db = session_factory()
            try:
                scan = crud.get_scan(db, scan_db_id)
                if scan and scan.status in ("queued", "running"):
                    scan.status = "failed"
                    scan.error_message = f"Scan exceeded {self._timeout}s timeout limit."
                    scan.completed_at = datetime.now(timezone.utc)
                    db.commit()
                    crud.create_activity_log(
                        db,
                        action="scan.timeout",
                        module=module_name,
                        status="error",
                        details={"scan_id": scan_uid, "timeout_seconds": self._timeout},
                    )
            finally:
                db.close()
            self._cleanup_tracking(scan_uid, dedup_key)
        finally:
            inner.shutdown(wait=False, cancel_futures=True)

    def _execute_task(
        self,
        *,
        scan_db_id: int,
        scan_uid: str,
        module_name: str,
        target: str,
        options: dict[str, Any],
        dedup_key: tuple[str, str],
        cancel_event: threading.Event,
        session_factory: sessionmaker[Session],
    ) -> None:
        db = session_factory()
        try:
            scan = crud.get_scan(db, scan_db_id)
            if scan is None:
                return
            if cancel_event.is_set() or scan.status == "cancelled":
                scan.status = "cancelled"
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                return

            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            db.commit()

            desc = MODULE_REGISTRY[module_name]
            output = desc.runner(target, options)

            # Check cancellation before persisting final completed state
            if cancel_event.is_set():
                scan.status = "cancelled"
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                crud.create_activity_log(
                    db,
                    action="scan.cancelled",
                    module=module_name,
                    status="warning",
                    details={"scan_id": scan_uid},
                )
                return

            for f in output.get("findings", []):
                crud.create_finding(
                    db,
                    scan_id=scan.id,
                    title=str(f.get("title", "Finding"))[:255],
                    description=str(f.get("description", "")),
                    severity=normalize_severity_db(f.get("severity")),
                    category=str(f.get("category", "general"))[:64],
                    evidence=f.get("evidence") or {},
                    recommendation=str(f.get("recommendation", "")),
                )

            scan.summary = output.get("summary") or {}
            scan.status = "completed"
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()

            crud.create_activity_log(
                db,
                action="scan.completed",
                module=module_name,
                status="success",
                details={
                    "scan_id": scan_uid,
                    "db_id": scan.id,
                    "target": target,
                    "findings_count": len(output.get("findings", [])),
                },
            )
        except Exception as exc:
            logger.exception("Unified scan %s (%s) failed: %s", scan_uid, module_name, exc)
            db.rollback()
            scan = crud.get_scan(db, scan_db_id)
            if scan is not None:
                scan.status = "failed"
                scan.error_message = f"{exc.__class__.__name__}: {exc}"[:1000]
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
            crud.create_activity_log(
                db,
                action="scan.failed",
                module=module_name,
                status="error",
                details={
                    "scan_id": scan_uid,
                    "error": exc.__class__.__name__,
                    "message": str(exc)[:300],
                },
            )
        finally:
            db.close()
            self._cleanup_tracking(scan_uid, dedup_key)

    def _cleanup_tracking(self, scan_uid: str, dedup_key: tuple[str, str]) -> None:
        with self._lock:
            if self._active_keys.get(dedup_key) == scan_uid:
                self._active_keys.pop(dedup_key, None)
            self._cancel_events.pop(scan_uid, None)
            self._futures.pop(scan_uid, None)

    def cancel_scan(self, db: Session, scan_ref: str) -> dict[str, Any] | None:
        scan = find_scan_by_ref(db, scan_ref)
        if scan is None:
            return None
        if scan.status not in ("queued", "running"):
            return serialize_unified_scan(db, scan)

        uid = scan.scan_uid or str(scan.id)
        with self._lock:
            ev = self._cancel_events.get(uid)
            if ev:
                ev.set()
            fut = self._futures.get(uid)
            if fut:
                fut.cancel()

        scan.status = "cancelled"
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(scan)
        crud.create_activity_log(
            db,
            action="scan.cancelled",
            module=resolve_module_name(scan.module_name or scan.scan_type),
            status="warning",
            details={"scan_id": uid, "db_id": scan.id},
        )
        return serialize_unified_scan(db, scan)


def find_scan_by_ref(db: Session, scan_ref: str) -> Scan | None:
    """Resolve a scan by UUID scan_uid or integer primary key id."""
    ref = scan_ref.strip()
    by_uid = db.execute(select(Scan).where(Scan.scan_uid == ref)).scalar_one_or_none()
    if by_uid is not None:
        return by_uid
    if ref.isdigit():
        return db.execute(select(Scan).where(Scan.id == int(ref))).scalar_one_or_none()
    return None


def serialize_unified_finding(f: Finding) -> dict[str, Any]:
    return {
        "finding_id": f.id,
        "title": f.title,
        "description": f.description,
        "severity": to_display_severity(f.severity),
        "category": f.category,
        "evidence": f.evidence or {},
        "recommendation": f.recommendation or "",
        "timestamp": f.created_at.isoformat(),
    }


def serialize_unified_scan(
    db: Session, scan: Scan, *, include_findings: bool = True
) -> dict[str, Any]:
    module_name = resolve_module_name(scan.module_name or scan.scan_type)
    desc = MODULE_REGISTRY.get(module_name)
    findings_rows = (
        list(
            db.execute(
                select(Finding).where(Finding.scan_id == scan.id).order_by(Finding.id.asc())
            ).scalars().all()
        )
        if include_findings
        else []
    )
    finding_count = (
        len(findings_rows)
        if include_findings
        else db.execute(
            select(func.count(Finding.id)).where(Finding.scan_id == scan.id)
        ).scalar_one()
    )

    summary = dict(scan.summary or {})
    if "total_findings" not in summary:
        summary["total_findings"] = finding_count

    return {
        "scan_id": scan.scan_uid or f"scan-{scan.id}",
        "db_id": scan.id,
        "module_name": module_name,
        "display_name": desc.display_name if desc else module_name,
        "target": scan.target,
        "status": scan.status,
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "created_at": scan.created_at.isoformat(),
        "summary": summary,
        "error_message": scan.error_message or "",
        "findings_count": finding_count,
        "findings": [serialize_unified_finding(f) for f in findings_rows] if include_findings else [],
    }


def list_unified_scans(
    db: Session,
    *,
    module_name: str | None = None,
    status_filter: str | None = None,
    query: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
    if module_name:
        mod = module_name.strip().lower()
        desc = MODULE_REGISTRY.get(mod)
        if desc:
            stmt = stmt.where(or_(Scan.module_name == mod, Scan.scan_type == desc.scan_type))
        else:
            stmt = stmt.where(or_(Scan.module_name == mod, Scan.scan_type == mod))
    if status_filter:
        stmt = stmt.where(Scan.status == status_filter.strip().lower())
    if query:
        like = f"%{query.strip()}%"
        stmt = stmt.where(
            or_(
                Scan.target.ilike(like),
                Scan.scan_uid.ilike(like),
                Scan.scan_type.ilike(like),
                Scan.module_name.ilike(like),
            )
        )
    rows = db.execute(stmt).scalars().all()
    return [serialize_unified_scan(db, s, include_findings=False) for s in rows]


def get_module_statuses(db: Session) -> list[dict[str, Any]]:
    scans = db.execute(select(Scan).order_by(Scan.created_at.desc())).scalars().all()
    out = []
    for mod_key, desc in MODULE_REGISTRY.items():
        mod_scans = [
            s for s in scans if resolve_module_name(s.module_name or s.scan_type) == mod_key
        ]
        active = sum(1 for s in mod_scans if s.status in ("queued", "running"))
        completed = sum(1 for s in mod_scans if s.status == "completed")
        failed = sum(1 for s in mod_scans if s.status == "failed")
        last_scan = mod_scans[0] if mod_scans else None
        out.append(
            {
                "module_name": mod_key,
                "display_name": desc.display_name,
                "description": desc.description,
                "route_prefix": desc.route_prefix,
                "frontend_path": desc.frontend_path,
                "input_mode": desc.input_mode,
                "requires_scope_allowlist": desc.requires_scope_allowlist,
                "operational_status": "running" if active > 0 else "ready",
                "total_scans": len(mod_scans),
                "active_scans": active,
                "completed_scans": completed,
                "failed_scans": failed,
                "last_run_at": last_scan.created_at.isoformat() if last_scan else None,
            }
        )
    return out


def get_unified_dashboard_stats(db: Session) -> dict[str, Any]:
    scans = db.execute(select(Scan).order_by(Scan.created_at.desc())).scalars().all()
    findings = db.execute(select(Finding)).scalars().all()
    activities = db.execute(
        select(ActivityLog).order_by(ActivityLog.created_at.desc()).limit(12)
    ).scalars().all()

    sev_dist = empty_severity_distribution()
    for f in findings:
        label = to_display_severity(f.severity)
        sev_dist[label] = sev_dist.get(label, 0) + 1

    active_scans = sum(1 for s in scans if s.status in ("queued", "running"))
    completed_scans = sum(1 for s in scans if s.status == "completed")
    failed_scans = sum(1 for s in scans if s.status == "failed")
    cancelled_scans = sum(1 for s in scans if s.status == "cancelled")

    return {
        "data_source": "REAL_LIVE",
        "metrics": {
            "total_scans": len(scans),
            "active_scans": active_scans,
            "completed_scans": completed_scans,
            "failed_scans": failed_scans,
            "cancelled_scans": cancelled_scans,
            "total_findings": len(findings),
        },
        "severity_distribution": [
            {"severity": label, "count": sev_dist[label]} for label in SEVERITY_ORDER
        ],
        "severity_map": sev_dist,
        "module_status": get_module_statuses(db),
        "recent_scans": [
            serialize_unified_scan(db, s, include_findings=False) for s in scans[:8]
        ],
        "recent_activity": [
            {
                "id": a.id,
                "action": a.action,
                "module": a.module,
                "status": a.status,
                "details": a.details or {},
                "timestamp": a.created_at.isoformat(),
            }
            for a in activities
        ],
    }


scan_manager = ScanManager(
    max_workers=get_settings().max_workers,
    task_timeout_seconds=60,
)

