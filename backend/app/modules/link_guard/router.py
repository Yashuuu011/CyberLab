"""API router for Module C: LinkGuard — Phishing & URL Analysis."""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.models import User
from app.core.schemas import UserRole
from app.database import get_db
from app.dependencies import require_roles
from app.modules.link_guard import service
from app.modules.link_guard.schemas import LinkGuardRequest

router = APIRouter(prefix="/api/linkguard", tags=["Module C: LinkGuard"])


@router.get("/status")
def module_status() -> dict:
    return {
        "module": "link_guard",
        "code": "C",
        "status": "interface_ready",
        "engine_integrated": False,
    }


@router.post("/analyze", status_code=status.HTTP_201_CREATED)
def analyze(
    payload: LinkGuardRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles(UserRole.ANALYST, UserRole.ADMIN)),
) -> dict:
    return service.analyze_url_preview(db, payload, actor=user.username)


@router.get("/history")
def history(limit: int = Query(default=25, ge=1, le=100), db: Session = Depends(get_db)) -> dict:
    items = service.list_history(db, limit=limit)
    return {"count": len(items), "history": items}

