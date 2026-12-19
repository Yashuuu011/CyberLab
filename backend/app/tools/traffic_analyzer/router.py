"""FastAPI router for Phase 7 Tool 5: Traffic Analyzer (offline PCAP/PCAPNG)."""

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import enforce_rate_limit
from app.tools.traffic_analyzer import service

router = APIRouter(prefix="/api/tools/traffic-analyzer", tags=["Phase 7: Traffic Analyzer"])


@router.post(
    "/upload",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit(bucket="tool_traffic_analyzer"))],
)
def upload_pcap(file: UploadFile = File(...), db: Session = Depends(get_db)) -> dict:
    """Analyze an uploaded offline PCAP/PCAPNG file (no live packet capture)."""
    try:
        return service.run_and_store_pcap_analysis(db, file)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/history")
def traffic_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict:
    items = service.get_traffic_history(db, limit=limit)
    return {"count": len(items), "history": items}

