"""FastAPI router for Phase 7 Tool 2: Website Reconnaissance."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.authorization import is_target_authorized
from app.database import get_db
from app.dependencies import enforce_rate_limit
from app.tools.web_recon import service
from app.tools.web_recon.schemas import WebReconRequest

router = APIRouter(prefix="/api/tools/web-recon", tags=["Phase 7: Website Reconnaissance"])


@router.post(
    "/analyze",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit(bucket="tool_web_recon"))],
)
def analyze_website(payload: WebReconRequest, db: Session = Depends(get_db)) -> dict:
    """Perform read-only reconnaissance strictly on explicitly authorized lab targets."""
    if get_settings().strict_scope_enforcement:
        allowed, reason = is_target_authorized(db, payload.url)
        if not allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)
    try:
        return service.run_and_store_recon(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/history")
def recon_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict:
    items = service.get_recon_history(db, limit=limit)
    return {"count": len(items), "history": items}

