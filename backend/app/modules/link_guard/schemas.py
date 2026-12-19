"""Pydantic schemas for Module C: LinkGuard URL Analysis."""

from pydantic import BaseModel, Field, field_validator


class LinkGuardRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2048)

    @field_validator("url")
    @classmethod
    def validate_scheme(cls, value: str) -> str:
        lower = value.strip().lower()
        if not (lower.startswith("http://") or lower.startswith("https://")):
            raise ValueError("Only http:// or https:// URLs are accepted.")
        return value.strip()

