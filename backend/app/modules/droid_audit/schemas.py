"""Pydantic schemas for Module D: DroidAudit (Android Security)."""

from pydantic import BaseModel, Field


class ApkAnalysisRequest(BaseModel):
    package_name: str = Field(..., min_length=3, max_length=255, pattern=r"^[a-zA-Z0-9._-]+$")
    file_name: str = Field(..., min_length=5, max_length=255)
    sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")

