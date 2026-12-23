"""Rule generation domain API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class GenerationCreateRequest(BaseModel):
    """Input payload to trigger a live generation run."""

    model_config = ConfigDict(extra="forbid")

    logical_rule_id: Optional[str] = Field(
        None, max_length=64, description="Optional logical rule group ID"
    )
    methodology: str = Field(
        "task03j_e2_brgdg_v1",
        description="Generation methodology: 'task03j_e2_brgdg_v1' (retained E2) or 'legacy_v1'",
    )
    provider_mode: Optional[str] = Field(
        None,
        description="Explicit selection provider: 'controlled', 'ollama', or null (auto from env)",
    )
    async_exec: bool = Field(
        False,
        description="When true, executes retained E2 pipeline asynchronously for long local Ollama runs",
    )


class GenerationStepResponse(BaseModel):
    """Granular audit record of a single generation stage."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Step UUID")
    generation_run_id: str = Field(..., description="Parent generation run UUID")
    stage_name: str = Field(
        ..., description="Stage name (e.g. CREATED, TICKET_INGESTED, RULE_READY)"
    )
    step_order: int = Field(..., ge=1, le=12, description="Stage order 1-12")
    status: str = Field(
        ..., description="Stage status: SUCCESS, FAILED, SKIPPED, NOT_AVAILABLE"
    )
    execution_mode: str = Field(
        ..., description="Mode: EXECUTED, IMPORTED_FROZEN, NOT_AVAILABLE, SKIPPED"
    )
    duration_ms: Optional[int] = Field(
        None, description="Measured wall-clock ms; null for lifecycle markers"
    )
    source_artifact_path: Optional[str] = Field(
        None, description="Relative POSIX path to source artifact"
    )
    source_artifact_sha256: Optional[str] = Field(
        None, description="SHA-256 digest of source artifact"
    )
    step_metadata: Optional[Dict[str, Any]] = Field(
        None, description="Structured stage metadata"
    )
    created_at: datetime = Field(..., description="Execution UTC timestamp")


class EvidenceSnapshotResponse(BaseModel):
    """Summary of fused evidence and graph provenance."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Snapshot UUID")
    generation_run_id: str = Field(..., description="Parent generation run UUID")
    bundle_id: Optional[str] = Field(None, description="Evidence bundle identifier")
    summary_json: Dict[str, Any] = Field(
        default_factory=dict, description="Summary counts and KG modes"
    )
    created_at: datetime = Field(..., description="Creation UTC timestamp")


class DetectionSpecificationResponse(BaseModel):
    """Authoritative intermediate detection specification."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Specification UUID")
    generation_run_id: str = Field(..., description="Parent generation run UUID")
    title: str = Field(..., description="Specification title")
    validation_status: str = Field(..., description="Validation status: VERIFIED")
    validated_confidence: Optional[float] = Field(
        None, description="Validated confidence score 0.0-1.0, or null when not persisted in frozen artifacts"
    )
    attack_techniques: List[Dict[str, Any]] = Field(
        default_factory=list, description="MITRE attack mappings"
    )
    log_source: Dict[str, Any] = Field(..., description="Grounded logsource definition")
    selection_conditions: List[Dict[str, Any]] = Field(
        ..., description="Detection selection predicates"
    )
    filters: List[Dict[str, Any]] = Field(
        default_factory=list, description="Exclusion filters"
    )
    condition: str = Field(..., description="Boolean condition string")
    spec_hash: str = Field(..., description="SHA-256 digest of specification")
    generated_at: datetime = Field(..., description="Generation UTC timestamp")


class GenerationRunResponse(BaseModel):
    """Detailed generation run response."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Generation run UUID")
    ticket_id: str = Field(..., description="Source security ticket UUID")
    mode: str = Field(..., description="FROZEN_DEMO or LIVE_GENERATION")
    status: str = Field(..., description="RUNNING, COMPLETED, FAILED")
    current_stage: str = Field(..., description="Final or current stage name")
    research_checkpoint: str = Field(..., description="Git commit SHA (f38dd00)")
    authoritative_case_id: Optional[str] = Field(
        None, description="Case ID if seeded"
    )
    generation_architecture: Optional[str] = Field(
        None, description="FROZEN_DEMO, KG_ASSISTED, FLAT_RETRIEVAL_NO_KG"
    )
    error_code: Optional[str] = Field(None, description="Error code if run failed")
    safe_error_message: Optional[str] = Field(
        None, description="Sanitized user-facing error message"
    )
    started_at: datetime = Field(..., description="Start UTC timestamp")
    completed_at: Optional[datetime] = Field(
        None, description="Completion UTC timestamp"
    )
    steps: List[GenerationStepResponse] = Field(
        default_factory=list, description="Stage execution steps"
    )
    evidence_snapshot: Optional[EvidenceSnapshotResponse] = Field(
        None, description="Evidence snapshot"
    )
    detection_specification: Optional[DetectionSpecificationResponse] = Field(
        None, description="Authoritative spec"
    )
    ticket_business_id: Optional[str] = Field(
        None, description="Source ticket human ID e.g. TKT-8841"
    )
    ticket_title: Optional[str] = Field(
        None, description="Source ticket title"
    )
    rule_id: Optional[str] = Field(
        None, description="Generated rule UUID"
    )
    logical_rule_id: Optional[str] = Field(
        None, description="Logical rule group ID e.g. RLE-SIG-1248"
    )
    rule_yaml: Optional[str] = Field(
        None, description="Compiled Sigma rule YAML"
    )
    llm_provenance_status: str = Field(
        "NOT_RECORDED",
        description="Whether request-scoped LLM provider telemetry was recorded (RECORDED | NOT_RECORDED)",
    )
    llm_provenance: Optional[Dict[str, Any]] = Field(
        None,
        description="Read-only request-scoped LLM execution telemetry summary (None for legacy uninstrumented runs)",
    )
    evidence_lineage_status: str = Field(
        "NOT_RECORDED",
        description="Whether 6-stage evidence lineage was recorded (RECORDED | NOT_RECORDED)",
    )
    evidence_lineage: Optional[Dict[str, Any]] = Field(
        None,
        description="Read-only 6-stage evidence lineage & claim attribution summary (None for legacy runs)",
    )
    graph_triple_lineage: Optional[Dict[str, Any]] = Field(
        None,
        description="Read-only separated graph-triple lineage summary (None for legacy runs)",
    )


class GenerationRunListResponse(BaseModel):
    """Paginated list of generation runs."""

    items: List[GenerationRunResponse] = Field(
        ..., description="List of generation run records"
    )
    total: int = Field(..., description="Total count matching filter")
    limit: int = Field(..., description="Pagination limit")
    offset: int = Field(..., description="Pagination offset")

