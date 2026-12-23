"""Rule evaluation domain API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class EvaluationCreateRequest(BaseModel):
    """Optional request hint to trigger evaluation against ground truth."""

    model_config = ConfigDict(extra="forbid")

    case_id: Optional[str] = Field(
        None,
        description="Optional case identifier hint (cannot override APP-2 eligibility checks)",
    )
    dataset_id: Optional[str] = Field(
        None,
        description="Explicit approved application evaluation dataset identifier",
    )
    dataset_version: Optional[str] = Field(
        None,
        description="Optional expected dataset version string",
    )


class EvaluationRunResponse(BaseModel):
    """Scientific evaluation outcome against ground truth (RULE-5)."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Evaluation run UUID")
    rule_id: str = Field(..., description="Evaluated rule UUID")
    evaluation_status: str = Field(
        ...,
        description="EVALUATED, PARTIALLY_EVALUATED, GROUND_TRUTH_UNAVAILABLE",
    )
    ground_truth_status: str = Field(
        ..., description="AVAILABLE, GROUND_TRUTH_UNAVAILABLE"
    )
    benchmark_type: str = Field(
        ..., description="CONTROLLED_PROCEDURE_DERIVED, NONE"
    )
    leakage_status: str = Field(
        ..., description="CLEAN, UNRESOLVED, LEAKAGE_CONFIRMED"
    )
    tp: Optional[int] = Field(
        None, description="True Positive count (null if ground truth unavailable)"
    )
    fp: Optional[int] = Field(
        None, description="False Positive count (null if ground truth unavailable)"
    )
    tn: Optional[int] = Field(
        None, description="True Negative count (null if ground truth unavailable)"
    )
    fn: Optional[int] = Field(
        None, description="False Negative count (null if ground truth unavailable)"
    )
    precision: Optional[float] = Field(
        None,
        description="Precision metric 0.0-1.0 (null if ground truth unavailable)",
    )
    recall: Optional[float] = Field(
        None,
        description="Recall metric 0.0-1.0 (null if ground truth unavailable)",
    )
    f1_score: Optional[float] = Field(
        None,
        description="F1-score 0.0-1.0 (null if ground truth unavailable)",
    )
    false_positive_rate: Optional[float] = Field(
        None,
        description="False Positive Rate 0.0-1.0 (null if ground truth unavailable)",
    )
    evidence_card_json: Optional[Dict[str, Any]] = Field(
        None, description="Scientific evidence card if available"
    )
    dataset_id: Optional[str] = Field(
        None, description="Approved evaluation dataset identifier when recorded"
    )
    dataset_version: Optional[str] = Field(
        None, description="Approved evaluation dataset version when recorded"
    )
    dataset_name: Optional[str] = Field(
        None, description="Display dataset name (e.g. dataset_id@version) when recorded"
    )
    evaluated_at: datetime = Field(..., description="Evaluation UTC timestamp")


class ApprovedDatasetSummaryResponse(BaseModel):
    """Read-only summary of an approved application evaluation dataset."""

    model_config = ConfigDict(extra="forbid")

    dataset_id: str
    version: str
    status: str
    benchmark_type: str
    evaluation_objective: str
    logsource: Dict[str, Any] = Field(default_factory=dict)
    required_fields: List[str] = Field(default_factory=list)
    event_counts: Dict[str, int] = Field(default_factory=dict)


class EvaluationEventDetailResponse(BaseModel):
    """Read-only authoritative detail projection for a single evaluated event."""

    model_config = ConfigDict(extra="forbid")

    evaluation_id: str
    event_id: str
    dataset_id: str
    dataset_version: str
    evaluation_unit: Optional[str] = None
    timestamp: Optional[str] = None
    logsource: Dict[str, Any] = Field(default_factory=dict)
    telemetry_fields: Dict[str, Any] = Field(default_factory=dict)
    ground_truth_label: str
    ground_truth_rationale: Optional[str] = None
    category: Optional[str] = None
    predicted_positive: Optional[bool] = None
    matched_predicates: List[str] = Field(default_factory=list)
    missing_fields: List[str] = Field(default_factory=list)
    classification: Optional[str] = None
    determinate_eligible: bool = False
    engine_status: Optional[str] = None
    engine_reason: Optional[str] = None
    execution_error: Optional[str] = None

