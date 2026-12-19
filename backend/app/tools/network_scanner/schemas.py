"""Pydantic v2 schemas for Phase 7 Tool 1: Network Scanner."""

from typing import Literal

from pydantic import BaseModel, Field


class NetworkDiscoveryRequest(BaseModel):
    subnet: str = Field(
        ...,
        min_length=7,
        max_length=32,
        description="Authorized private IPv4 host or CIDR (max /24, e.g., 127.0.0.1/32 or 192.168.56.0/24)",
    )
    probe_ports: list[int] = Field(
        default_factory=lambda: [22, 80, 443, 3389, 5432, 8000],
        max_length=12,
        description="Up to 12 TCP ports for lightweight connect-based liveness detection",
    )
    timeout_seconds: float = Field(default=0.25, ge=0.05, le=2.0)
    max_hosts: int = Field(default=64, ge=1, le=254)


class DiscoveredHost(BaseModel):
    ip: str
    hostname: str | None
    mac_address: str | None
    status: Literal["up"]
    open_ports: list[int]
    discovery_method: str


class NetworkDiscoveryResponse(BaseModel):
    scan_id: int
    subnet: str
    status: str
    data_source: str
    hosts_checked: int
    active_host_count: int
    duration_seconds: float
    hosts: list[DiscoveredHost]
    started_at: str
    completed_at: str

