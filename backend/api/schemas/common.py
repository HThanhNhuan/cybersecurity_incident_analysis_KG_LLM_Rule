"""Common shared API error models."""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, ConfigDict, Field


class ErrorDetail(BaseModel):
    """Structured error information."""

    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., description="Canonical error code enumeration")
    message: str = Field(..., description="Sanitized, human-readable message")
    stage: Optional[str] = Field(None, description="Workflow stage where failure occurred")


class ErrorResponse(BaseModel):
    """Standardized error envelope for all 4xx/5xx responses."""

    model_config = ConfigDict(extra="forbid")

    error: ErrorDetail = Field(..., description="Error detail object")
    generation_run_id: Optional[str] = Field(
        None, description="Associated generation run UUID if execution began"
    )

