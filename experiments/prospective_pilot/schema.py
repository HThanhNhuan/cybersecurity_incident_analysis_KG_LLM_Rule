"""Trial Artifact Schema for Prospective Pilot Experiments (EXP-PROSP-01 & EXP-PROSP-02).

Complies with WP6 requirements:
- Machine-readable trial schema supporting SUCCESS, FAILED, SKIPPED, TIMED_OUT, INCOMPLETE, DRY_RUN.
- Records actual values only.
- Strict nullability: never encodes missing numeric metrics as 0.0.
- Phase 5 Ground-Truth Gate preservation.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class TokenUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    input_tokens: Optional[int] = Field(default=None, description="Input prompt tokens consumed.")
    output_tokens: Optional[int] = Field(default=None, description="Output completion tokens consumed.")
    total_tokens: Optional[int] = Field(default=None, description="Total tokens consumed.")


class KGExposureEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    arm: str = Field(description="Architecture arm (KG_ASSISTED or FLAT_RETRIEVAL_NO_KG).")
    kg_mode: str = Field(description="KG execution mode (EXECUTED, NOT_AVAILABLE_FLAT_RETRIEVAL, DISABLED).")
    kg_contributed_to_fusion: bool = Field(default=False, description="Whether KG expansion influenced fusion.")
    kg_candidate_count: int = Field(default=0, description="Count of candidate entities/relations discovered via KG.")
    kg_path_count: int = Field(default=0, description="Count of multi-hop paths traversed.")
    kg_edge_count: int = Field(default=0, description="Count of operational edges traversed.")
    discovered_evidence_ids: List[str] = Field(default_factory=list, description="Evidence IDs discovered via KG expansion.")
    fusion_selected_evidence_ids: List[str] = Field(default_factory=list, description="Evidence IDs selected during fusion.")
    context_included_evidence_ids: List[str] = Field(default_factory=list, description="Evidence IDs included in prompt context.")
    injected_kg_triples_count: int = Field(default=0, description="Count of structured KG triples injected directly into prompt.")
    prompt_injected_evidence_ids: List[str] = Field(default_factory=list, description="Prompt-injected evidence IDs.")
    cited_evidence_ids: Optional[List[str]] = Field(default=None, description="Evidence IDs cited by LLM in returned draft (None if not executed).")


class StageExecutionOutcome(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    step_order: int
    stage_name: str
    status: str
    execution_mode: str
    duration_ms: Optional[int] = None
    step_metadata: Dict[str, Any] = Field(default_factory=dict)


class ConfusionMatrixCounts(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tp: Optional[int] = Field(default=None, description="True positives (None if unlabelled/not evaluated).")
    fp: Optional[int] = Field(default=None, description="False positives (None if unlabelled/not evaluated).")
    tn: Optional[int] = Field(default=None, description="True negatives (None if unlabelled/not evaluated).")
    fn: Optional[int] = Field(default=None, description="False negatives (None if unlabelled/not evaluated).")


class PerformanceMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    precision: Optional[float] = Field(default=None, description="Precision score (None if unlabelled/not evaluated).")
    recall: Optional[float] = Field(default=None, description="Recall score (None if unlabelled/not evaluated).")
    f1: Optional[float] = Field(default=None, description="F1 score (None if unlabelled/not evaluated).")
    fpr: Optional[float] = Field(default=None, description="False positive rate (None if unlabelled/not evaluated).")


class TrialArtifactSchema(BaseModel):
    """Authoritative trial record schema for prospective live and paired ablation experiments."""

    model_config = ConfigDict(extra="forbid")

    # Core Identifiers
    experiment_id: str = Field(description="Experiment identifier (e.g., EXP-PROSP-01, EXP-PROSP-02).")
    trial_id: str = Field(description="Unique trial identifier (UUID or structured trial code).")
    case_id: str = Field(description="Incident ticket or benchmark case identifier.")
    arm: str = Field(description="Architecture arm (KG_ASSISTED or FLAT_RETRIEVAL_NO_KG).")
    repetition_index: int = Field(description="Repetition index (1-based index: 1..3).")
    execution_order: int = Field(description="Sequential trial execution position in schedule.")

    # Model and Provider Runtime
    model_identifier: Optional[str] = Field(default=None, description="Explicit provider model string (e.g., gemini-2.5-flash).")
    provider_config: Dict[str, Any] = Field(default_factory=dict, description="Configuration parameters (temperature, timeout, etc.).")

    # Fingerprints and Context
    prompt_fingerprint: Optional[str] = Field(default=None, description="SHA-256 digest of exact assembled prompt.")
    context_fingerprint: Optional[str] = Field(default=None, description="SHA-256 digest of canonical DetectionGenerationContext.")
    kg_exposure: KGExposureEvidence = Field(description="Detailed KG intervention and exposure diagnostics.")

    # Execution Telemetry
    request_count: int = Field(default=0, description="Number of LLM requests made (strictly 1 for pilot, 0 for dry-run).")
    api_outcome: str = Field(description="API transport outcome (SUCCESS, FAILED, TIMED_OUT, SKIPPED, DRY_RUN, AUTH_ERROR, etc.).")
    latency_ms: Optional[float] = Field(default=None, description="Provider API latency in milliseconds.")
    tokens: Optional[TokenUsage] = Field(default=None, description="Token consumption (None if unavailable).")

    # Pipeline Stages (1..12)
    stages: Dict[str, StageExecutionOutcome] = Field(default_factory=dict, description="Stage-by-stage execution outcomes.")

    # Scientific Quality and Validation
    validator_decision: Optional[str] = Field(default=None, description="Gate 1 specification validator decision (ACCEPTED, REJECTED, GATE_FAILED, etc.).")
    recorded_confidence: Optional[float] = Field(default=None, description="Exact recorded Stage 9 confidence score (None if not evaluated; never 0.0 for missing).")
    confidence_factors: Optional[Dict[str, Optional[float]]] = Field(default=None, description="Factor decomposition (evidence_factor, schema_factor, etc.).")
    constraint_violations: List[str] = Field(default_factory=list, description="Canonical C1-C10 constraint violations detected.")
    compilation_status: Optional[str] = Field(default=None, description="Stage 10 Sigma compilation status (COMPILED, FAILED, SKIPPED).")
    conformance_evidence: Optional[Dict[str, Any]] = Field(default=None, description="Stage 11 schema and structural conformance evidence.")
    rule_lifecycle_state: Optional[str] = Field(default=None, description="Final rule state (PROMOTED, STAGED, REJECTED, FAILED).")
    artifact_digest: Optional[str] = Field(default=None, description="SHA-256 digest of compiled Sigma rule YAML artifact.")

    # Detection Effectiveness (Phase 5 Ground-Truth Gate)
    evaluation_status: str = Field(
        default="DETECTION_EFFECTIVENESS_NOT_EVALUATED",
        description="Evaluation status under Ground-Truth Gate (EVALUATED, DETECTION_EFFECTIVENESS_NOT_EVALUATED, GATE_SKIPPED)."
    )
    ground_truth_source: Optional[str] = Field(default=None, description="Ground truth benchmark source (None for unlabelled operational tickets).")
    ground_truth_revision: Optional[str] = Field(default=None, description="Ground truth dataset revision / commit hash.")
    confusion_matrix: Optional[ConfusionMatrixCounts] = Field(default=None, description="Confusion matrix (strictly None if unlabelled).")
    metrics: Optional[PerformanceMetrics] = Field(default=None, description="Detection metrics (strictly None if unlabelled).")

    # Errors and Logging
    error_code: Optional[str] = Field(default=None, description="Standard error code if trial failed.")
    error_message: Optional[str] = Field(default=None, description="Sanitized diagnostic error message.")
    timestamp_iso: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="UTC timestamp of trial execution."
    )


class ExperimentManifest(BaseModel):
    """Manifest describing a full prospective experiment run."""

    model_config = ConfigDict(extra="forbid")

    experiment_id: str
    description: str
    execution_mode: str = Field(description="DRY_RUN or LIVE_EXECUTION")
    call_budget: int
    total_calls_consumed: int
    started_at_iso: str
    completed_at_iso: Optional[str] = None
    status: str = Field(description="IN_PROGRESS, COMPLETED, HARD_STOPPED, FAILED")
    stopping_reason: Optional[str] = None
    isolation_snapshot_db: str
    staging_db_sha256: Optional[str] = None
    authoritative_db_preserved: bool = True
    trials: List[TrialArtifactSchema] = Field(default_factory=list)
