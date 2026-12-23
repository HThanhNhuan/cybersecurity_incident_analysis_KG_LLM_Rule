"""Data Transfer Objects for telemetry replay workflow (RULE-4)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.persistence.models import ReplayRunRecord


class ReplayExecutionInputDTO(BaseModel):
    """Input DTO to trigger rule replay against telemetry."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., description="Target SigmaRule primary key UUID")
    telemetry_file: Optional[str] = Field(
        default=None,
        description="Optional path to custom telemetry JSONL (defaults to case/standard telemetry)",
    )


class ReplayRunDTO(BaseModel):
    """DTO representing a completed or failed telemetry replay execution."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    rule_id: str
    replay_status: str  # PASS, NO_MATCH, TOOL_ERROR
    telemetry_source: str
    events_evaluated: int
    match_count: int
    execution_error_count: int
    raw_matches: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Raw alert matches; alerts on unlabeled telemetry remain formally UNKNOWN",
    )
    executed_at: datetime

    @classmethod
    def from_record(cls, record: ReplayRunRecord) -> ReplayRunDTO:
        return cls(
            id=record.id,
            rule_id=record.rule_id,
            replay_status=record.replay_status,
            telemetry_source=record.telemetry_source,
            events_evaluated=record.events_evaluated,
            match_count=record.match_count,
            execution_error_count=record.execution_error_count,
            raw_matches=record.raw_matches or [],
            executed_at=record.executed_at,
        )

