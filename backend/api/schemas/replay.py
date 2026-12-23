"""Telemetry replay domain API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List
from pydantic import BaseModel, ConfigDict, Field


class ReplayRunResponse(BaseModel):
    """Telemetry replay execution outcome (RULE-4)."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Replay run UUID")
    rule_id: str = Field(..., description="Evaluated rule UUID")
    replay_status: str = Field(..., description="PASS, NO_MATCH, TOOL_ERROR")
    telemetry_source: str = Field(..., description="Telemetry source name")
    events_evaluated: int = Field(
        ..., ge=0, description="Count of executable events evaluated"
    )
    match_count: int = Field(..., ge=0, description="Count of matched events")
    execution_error_count: int = Field(
        ..., ge=0, description="Count of execution errors"
    )
    raw_matches: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Raw alert triggers (alert_classification = UNKNOWN)",
    )
    executed_at: datetime = Field(..., description="Replay UTC timestamp")

