"""FastAPI router for Phase 7 Tool 1: Network Scanner."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import enforce_rate_limit
from app.tools.network_scanner import service
from app.tools.network_scanner.schemas import NetworkDiscoveryRequest, NetworkDiscoveryResponse

router = APIRouter(prefix="/api/tools/network", tags=["Phase 7: Network Scanner"])


@router.post(
    "/discover",
    response_model=NetworkDiscoveryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit(bucket="tool_network"))],
)
def discover_network(
    payload: NetworkDiscoveryRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Discover active hosts inside an authorized private IPv4 lab subnet."""
    try:
        return service.run_and_store_discovery(db, payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/history")
def network_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict:
    items = service.get_discovery_history(db, limit=limit)
    return {"count": len(items), "history": items}

