"""FastAPI router for Phase 7 Tool 3: Vulnerability Scanner."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.authorization import is_target_authorized
from app.database import get_db
from app.dependencies import enforce_rate_limit
from app.tools.vuln_scanner import service
from app.tools.vuln_scanner.schemas import VulnAssessmentRequest

router = APIRouter(prefix="/api/tools/vuln-scanner", tags=["Phase 7: Vulnerability Scanner"])


@router.post(
    "/assess",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit(bucket="tool_vuln_scanner"))],
)
def run_assessment(payload: VulnAssessmentRequest, db: Session = Depends(get_db)) -> dict:
    """Run non-destructive configuration checks against an authorized lab URL."""
    if get_settings().strict_scope_enforcement:
        allowed, reason = is_target_authorized(db, payload.url)
        if not allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)
    try:
        return service.run_and_store_assessment(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/history")
def assessment_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict:
    items = service.get_assessment_history(db, limit=limit)
    return {"count": len(items), "history": items}

