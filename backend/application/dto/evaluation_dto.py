"""Data Transfer Objects for experimental evaluation workflow (RULE-5)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.persistence.models import EvaluationRunRecord


class EvaluationExecutionInputDTO(BaseModel):
    """Input DTO to trigger rule evaluation against ground truth."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., description="Target SigmaRule primary key UUID")
    case_id: Optional[str] = Field(
        default=None,
        description="Optional case identifier (e.g. case_01_powershell_encoded)",
    )


class EvaluationRunDTO(BaseModel):
    """DTO representing an experimental benchmark evaluation run."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    rule_id: str
    evaluation_status: str  # EVALUATED, PARTIALLY_EVALUATED, GROUND_TRUTH_UNAVAILABLE
    ground_truth_status: str  # AVAILABLE, GROUND_TRUTH_UNAVAILABLE, LEAKAGE_EXCLUDED
    benchmark_type: str  # CONTROLLED_PROCEDURE_DERIVED, EMPIRICAL_LABELED, NONE
    leakage_status: str  # CLEAN, UNRESOLVED, LEAKAGE_CONFIRMED
    tp: Optional[int] = None
    fp: Optional[int] = None
    tn: Optional[int] = None
    fn: Optional[int] = None
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    false_positive_rate: Optional[float] = None
    evidence_card_json: Optional[Dict[str, Any]] = None
    dataset_id: Optional[str] = None
    dataset_version: Optional[str] = None
    dataset_name: Optional[str] = None
    evaluated_at: datetime

    @classmethod
    def from_record(cls, record: EvaluationRunRecord) -> EvaluationRunDTO:
        card = record.evidence_card_json if isinstance(record.evidence_card_json, dict) else {}
        dataset_id = card.get("dataset_id")
        dataset_version = card.get("dataset_version")
        dataset_name = card.get("dataset_name") or (
            f"{dataset_id}@{dataset_version}" if dataset_id and dataset_version else dataset_id
        )
        return cls(
            id=record.id,
            rule_id=record.rule_id,
            evaluation_status=record.evaluation_status,
            ground_truth_status=record.ground_truth_status,
            benchmark_type=record.benchmark_type,
            leakage_status=record.leakage_status,
            tp=record.tp,
            fp=record.fp,
            tn=record.tn,
            fn=record.fn,
            precision=record.precision,
            recall=record.recall,
            f1_score=record.f1_score,
            false_positive_rate=record.false_positive_rate,
            evidence_card_json=record.evidence_card_json,
            dataset_id=dataset_id,
            dataset_version=dataset_version,
            dataset_name=dataset_name,
            evaluated_at=record.evaluated_at,
        )

