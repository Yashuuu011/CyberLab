"""API router for Module H: Digital Forensics."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.schemas import DataSource
from app.database import get_db
from app.modules.forensics import service
from app.modules.forensics.schemas import HashVerifyRequest

router = APIRouter(prefix="/api/forensics", tags=["Module H: Digital Forensics"])


@router.get("/status")
def module_status() -> dict:
    return {
        "module": "forensics",
        "code": "H",
        "status": "interface_ready",
        "engine_integrated": False,
    }


@router.post("/hash-verify")
def hash_verify(payload: HashVerifyRequest) -> dict:
    return service.verify_hash_pair(payload)


@router.get("/cases")
def list_cases() -> dict:
    return {
        "data_source": DataSource.DEMO_SIMULATED.value,
        "count": 0,
        "cases": [],
        "note": "Full case & chain-of-custody workspace scheduled for Phase 6.",
    }


@router.get("/timeline")
def timeline(limit: int = Query(default=30, ge=1, le=100), db: Session = Depends(get_db)) -> dict:
    return service.get_timeline(db, limit=limit)

