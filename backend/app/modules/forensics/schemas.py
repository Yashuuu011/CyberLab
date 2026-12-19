"""Pydantic schemas for Module H: Digital Forensics."""

from pydantic import BaseModel, Field


class HashVerifyRequest(BaseModel):
    expected_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    actual_sha256: str = Field(..., pattern=r"^[a-fA-F0-9]{64}$")
    label: str = Field(default="evidence-item", max_length=128)

