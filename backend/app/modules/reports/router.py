"""API router for Module R: Security Reports."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.models import User
from app.core.schemas import UserRole
from app.database import get_db
from app.dependencies import require_roles
from app.modules.reports import service
from app.modules.reports.schemas import ReportCreateRequest

router = APIRouter(prefix="/api/reports", tags=["Module R: Security Reports"])


@router.get("")
def list_reports(
    module: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    items = service.list_reports(db, module=module, limit=limit)
    return {"count": len(items), "reports": items}


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict:
    report = service.create_report(db, payload, actor=user.username)
    record_audit_event(
        db,
        action="report.generated",
        actor_id=user.id,
        actor_username=user.username,
        resource=f"report:{report['id']}",
        method="POST",
        path=request.url.path,
        status_code=201,
        client_ip=request.client.host if request.client else "local",
    )
    return report


@router.get("/{report_id}")
def get_report(report_id: int, db: Session = Depends(get_db)) -> dict:
    report = service.get_report(db, report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    return report


@router.delete("/{report_id}")
def delete_report(
    report_id: int,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> dict:
    deleted = service.delete_report(db, report_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    return {"deleted": True, "id": report_id}

