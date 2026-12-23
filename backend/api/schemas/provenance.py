"""Rule provenance lineage graph schemas."""

from __future__ import annotations

from typing import Any, Dict
from pydantic import BaseModel, ConfigDict, Field

from backend.api.schemas.rules import RuleSummaryResponse


class RuleProvenanceResponse(BaseModel):
    """End-to-end scientific lineage from source ticket to evaluation."""

    model_config = ConfigDict(extra="forbid")

    rule: RuleSummaryResponse = Field(..., description="Target rule summary")
    lineage: Dict[str, Any] = Field(
        ...,
        description="Structured lineage graph detailing ticket, generation run, steps, spec, validations, translations, replays, and evaluations",
    )

