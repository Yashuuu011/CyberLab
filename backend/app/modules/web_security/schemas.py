"""Pydantic schemas for Module B: Web Security Analyzer (WebSec)."""

from pydantic import BaseModel, Field, field_validator


class WebAnalysisRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=1024)
    check_headers: bool = True
    check_tls: bool = True

    @field_validator("url")
    @classmethod
    def validate_http_scheme(cls, value: str) -> str:
        lower = value.strip().lower()
        if not (lower.startswith("http://") or lower.startswith("https://")):
            raise ValueError("URL must begin with http:// or https://")
        return value.strip()

