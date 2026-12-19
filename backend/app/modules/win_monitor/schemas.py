"""Pydantic schemas for Module E: WinMonitor (Windows Endpoint Security)."""

from pydantic import BaseModel


class ProcessItem(BaseModel):
    pid: int
    name: str
    status: str
    memory_mb: float

