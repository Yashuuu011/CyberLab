"""FastAPI router for Phase 7 Tool 4: File Analyzer (static only)."""

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import enforce_rate_limit
from app.tools.file_analyzer import service

router = APIRouter(prefix="/api/tools/file-analyzer", tags=["Phase 7: File Analyzer"])


@router.post(
    "/upload",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit(bucket="tool_file_analyzer"))],
)
def upload_and_analyze(file: UploadFile = File(...), db: Session = Depends(get_db)) -> dict:
    """Quarantine and statically analyze an uploaded file (never executes files)."""
    try:
        return service.run_and_store_file_analysis(db, file)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc


@router.get("/history")
def file_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict:
    items = service.get_file_history(db, limit=limit)
    return {"count": len(items), "history": items}

