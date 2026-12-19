"""API router for Module B: Web Security Analyzer (WebSec)."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.authorization import is_target_authorized
from app.core.models import User
from app.core.schemas import UserRole
from app.database import get_db
from app.dependencies import require_roles
from app.modules.web_security import service
from app.modules.web_security.schemas import WebAnalysisRequest

router = APIRouter(prefix="/api/websec", tags=["Module B: Web Security"])


@router.get("/status")
def module_status() -> dict:
    return {
        "module": "web_security",
        "code": "B",
        "status": "interface_ready",
        "engine_integrated": False,
    }


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
def analyze_url(
    payload: WebAnalysisRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict:
    if get_settings().strict_scope_enforcement:
        allowed, reason = is_target_authorized(db, payload.url)
        if not allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)
    return service.create_analysis(db, payload, actor=user.username)


@router.get("/scans")
def list_scans(limit: int = Query(default=25, ge=1, le=100), db: Session = Depends(get_db)) -> dict:
    scans = service.list_scans(db, limit=limit)
    return {"count": len(scans), "scans": scans}


@router.get("/owasp-labs")
def list_owasp_labs() -> dict:
    return {"count": len(service.OWASP_LABS), "labs": service.OWASP_LABS}

