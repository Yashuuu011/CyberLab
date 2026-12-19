"""Pydantic schemas for Module G: NetWatch (Network Traffic Analysis)."""

from pydantic import BaseModel, Field


class TrafficFilter(BaseModel):
    protocol: str | None = Field(default=None, pattern=r"^(tcp|udp|dns|icmp|http|tls)$")

