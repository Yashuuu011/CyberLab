"""Pydantic schemas for Module A: Network Scanner (NetRecon)."""

from typing import Literal

from pydantic import BaseModel, Field


class NetworkScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=255, description="Authorized IP, hostname, or CIDR")
    scan_profile: Literal["quick", "discovery", "service_enum", "dns"] = "quick"
    ports: str = Field(default="1-1024", pattern=r"^[0-9,\-\s]+$", max_length=128)


class NetworkScanSummary(BaseModel):
    id: int
    module: str
    target: str
    scan_type: str
    status: str
    data_source: str
    summary: str
    created_by: str
    created_at: str

