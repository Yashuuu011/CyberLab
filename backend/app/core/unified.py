"""Standardized Phase 8 severity classifications and unified scan/finding schemas."""

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class UnifiedSeverity(StrEnum):
    """Consistent 5-tier severity taxonomy used across all 5 integrated modules."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


SEVERITY_ORDER: list[str] = [
    UnifiedSeverity.CRITICAL.value,
    UnifiedSeverity.HIGH.value,
    UnifiedSeverity.MEDIUM.value,
    UnifiedSeverity.LOW.value,
    UnifiedSeverity.INFORMATIONAL.value,
]

_TO_DB_MAP: dict[str, str] = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "informational": "INFO",
}

_TO_DISPLAY_MAP: dict[str, str] = {
    "CRITICAL": UnifiedSeverity.CRITICAL.value,
    "HIGH": UnifiedSeverity.HIGH.value,
    "MEDIUM": UnifiedSeverity.MEDIUM.value,
    "LOW": UnifiedSeverity.LOW.value,
    "INFO": UnifiedSeverity.INFORMATIONAL.value,
    "INFORMATIONAL": UnifiedSeverity.INFORMATIONAL.value,
}


def normalize_severity_db(raw: str | None) -> str:
    """Map any severity alias to DB CHECK-constraint uppercase without inflating risk."""
    if not raw:
        return "INFO"
    return _TO_DB_MAP.get(raw.strip().lower(), "INFO")


def to_display_severity(raw: str | None) -> str:
    """Map stored/raw severity to the canonical Phase 8 display label."""
    if not raw:
        return UnifiedSeverity.INFORMATIONAL.value
    return _TO_DISPLAY_MAP.get(raw.strip().upper(), UnifiedSeverity.INFORMATIONAL.value)


def empty_severity_distribution() -> dict[str, int]:
    return {label: 0 for label in SEVERITY_ORDER}


class UnifiedFinding(BaseModel):
    finding_id: int | str
    title: str
    description: str
    severity: Literal["Critical", "High", "Medium", "Low", "Informational"]
    category: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommendation: str = ""
    timestamp: str


class UnifiedScanResult(BaseModel):
    scan_id: str
    db_id: int
    module_name: str
    display_name: str
    target: str
    status: Literal["queued", "running", "completed", "failed", "cancelled"]
    started_at: str | None
    completed_at: str | None
    created_at: str
    summary: dict[str, Any] = Field(default_factory=dict)
    error_message: str = ""
    findings: list[UnifiedFinding] = Field(default_factory=list)


class UnifiedScanLaunchRequest(BaseModel):
    module_name: Literal["network_scanner", "web_recon", "vuln_scanner"]
    target: str = Field(..., min_length=1, max_length=1024)
    options: dict[str, Any] = Field(default_factory=dict)

