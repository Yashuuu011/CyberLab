"""Pydantic schemas for Phase 7 Tool 3: Vulnerability Scanner."""

from pydantic import BaseModel, Field, field_validator


class VulnAssessmentRequest(BaseModel):
    url: str = Field(..., min_length=7, max_length=1024, description="Authorized http:// or https:// lab URL")
    timeout_seconds: float = Field(default=6.0, ge=1.0, le=15.0)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not (cleaned.lower().startswith("http://") or cleaned.lower().startswith("https://")):
            raise ValueError("URL must start with http:// or https://")
        return cleaned

