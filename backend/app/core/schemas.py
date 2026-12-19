"""Shared Pydantic v2 enums and response schemas across CyberLab."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class DataSource(StrEnum):
    """Mandatory provenance label — prevents simulated data from posing as real findings."""

    REAL_LIVE = "REAL_LIVE"
    REAL_IMPORTED = "REAL_IMPORTED"
    DEMO_SIMULATED = "DEMO_SIMULATED"


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class UserRole(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AlertStatus(StrEnum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class MessageResponse(BaseModel):
    message: str
    data: dict[str, Any] = Field(default_factory=dict)

