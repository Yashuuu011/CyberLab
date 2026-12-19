"""Pydantic schemas for Phase 7 Tool 2: Website Reconnaissance."""

from pydantic import BaseModel, Field, field_validator


class WebReconRequest(BaseModel):
    url: str = Field(..., min_length=7, max_length=1024, description="Authorized http:// or https:// lab URL")
    check_dns: bool = True
    check_tls: bool = True
    timeout_seconds: float = Field(default=6.0, ge=1.0, le=15.0)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not (cleaned.lower().startswith("http://") or cleaned.lower().startswith("https://")):
            raise ValueError("URL must start with http:// or https://")
        return cleaned

