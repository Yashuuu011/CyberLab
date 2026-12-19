"""Pydantic schemas for Module R: Security Reports."""

from typing import Literal

from pydantic import BaseModel, Field


class ReportCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    report_type: Literal["assessment", "forensic", "executive", "compliance"] = "assessment"
    module: str = Field(default="all", min_length=2, max_length=64)
    report_format: Literal["json", "html", "csv"] = "json"
    summary: str = Field(default="", max_length=2000)

