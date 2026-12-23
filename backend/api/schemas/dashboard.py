"""Dashboard summary schemas."""

from __future__ import annotations

from typing import Any, Dict, Optional
from pydantic import BaseModel, ConfigDict, Field


class DashboardSummaryResponse(BaseModel):
    """Aggregated demonstrator counts and frozen research benchmark summary."""

    model_config = ConfigDict(extra="forbid")

    application: Dict[str, int] = Field(
        ...,
        description="Live application counts: ticket_count, generation_run_count, completed_generation_count, failed_generation_count, abstained_generation_count, running_generation_count, rule_count, active_rule_count, frozen_case_count",
    )
    controlled_benchmark: Dict[str, Any] = Field(
        ...,
        description="Frozen research metrics (RULE-5): scope, macro_precision, macro_recall, macro_f1, macro_fpr, leakage_status, verdict, note",
    )
    sigma_conformance: Dict[str, Any] = Field(
        ...,
        description="Frozen conformance metrics (RULE-2): scope, pysigma_parse_rate, json_schema_valid_rate, overall_status",
    )
    ticket_severity_counts: Optional[Dict[str, int]] = Field(
        default=None,
        description="Live ticket counts grouped by severity",
    )
    rule_status_counts: Optional[Dict[str, int]] = Field(
        default=None,
        description="Live rule counts grouped by status and validation state",
    )
    operational_conformance: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Live operational validation conformance numerator, denominator, and rate",
    )
    run_status_breakdown: Optional[Dict[str, int]] = Field(
        default=None,
        description="Persisted generation_runs grouped by actual lifecycle status",
    )
    run_origin_breakdown: Optional[Dict[str, int]] = Field(
        default=None,
        description="Persisted generation_runs grouped by actual execution mode/origin",
    )

