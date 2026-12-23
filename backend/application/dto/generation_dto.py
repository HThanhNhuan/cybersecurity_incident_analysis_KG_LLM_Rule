"""Data Transfer Objects for generation workflows and intermediate artifacts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from backend.detection_spec.provider_telemetry import (
    normalize_bool_provenance,
    normalize_external_execution_verified,
)
from backend.persistence.models import (
    DetectionSpecificationRecord,
    EvidenceSnapshotRecord,
    GenerationRunRecord,
    GenerationStepRecord,
)


class StartGenerationInputDTO(BaseModel):
    """Input DTO to start a rule generation run."""

    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(..., description="Ticket UUID or business ticket ID")
    mode: str = Field(
        default="FROZEN_DEMO",
        description="Execution mode: FROZEN_DEMO or LIVE_GENERATION",
    )
    case_id: Optional[str] = Field(
        default=None,
        description="Optional case identifier for FROZEN_DEMO (e.g. case_01_powershell_encoded)",
    )


class GenerationStepDTO(BaseModel):
    """DTO representing a single stage execution step."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    generation_run_id: str
    stage_name: str
    step_order: int
    status: str
    execution_mode: str = "EXECUTED"
    duration_ms: Optional[int] = None
    source_artifact_path: Optional[str] = None
    source_artifact_sha256: Optional[str] = None
    step_metadata: Optional[Dict[str, Any]] = None
    created_at: datetime

    @classmethod
    def from_record(cls, record: GenerationStepRecord) -> GenerationStepDTO:
        return cls(
            id=record.id,
            generation_run_id=record.generation_run_id,
            stage_name=record.stage_name,
            step_order=record.step_order,
            status=record.status,
            execution_mode=getattr(record, "execution_mode", "EXECUTED"),
            duration_ms=record.duration_ms,
            source_artifact_path=getattr(record, "source_artifact_path", None),
            source_artifact_sha256=getattr(record, "source_artifact_sha256", None),
            step_metadata=record.step_metadata,
            created_at=record.created_at,
        )


class EvidenceSnapshotDTO(BaseModel):
    """DTO representing evidence snapshot and provenance pointers."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    generation_run_id: str
    retrieval_artifact_path: Optional[str] = None
    retrieval_sha256: Optional[str] = None
    kg_artifact_path: Optional[str] = None
    kg_sha256: Optional[str] = None
    fusion_artifact_path: Optional[str] = None
    fusion_sha256: Optional[str] = None
    bundle_id: Optional[str] = None
    summary_json: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @classmethod
    def from_record(cls, record: EvidenceSnapshotRecord) -> EvidenceSnapshotDTO:
        return cls(
            id=record.id,
            generation_run_id=record.generation_run_id,
            retrieval_artifact_path=record.retrieval_artifact_path,
            retrieval_sha256=record.retrieval_sha256,
            kg_artifact_path=record.kg_artifact_path,
            kg_sha256=record.kg_sha256,
            fusion_artifact_path=record.fusion_artifact_path,
            fusion_sha256=record.fusion_sha256,
            bundle_id=record.bundle_id,
            summary_json=record.summary_json or {},
            created_at=record.created_at,
        )


class DetectionSpecificationDTO(BaseModel):
    """DTO representing the authoritative detection specification."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    generation_run_id: str
    title: str
    validation_status: str
    validated_confidence: Optional[float] = None
    attack_techniques: List[Dict[str, Any]] = Field(default_factory=list)
    log_source: Dict[str, Any] = Field(default_factory=dict)
    selection_conditions: List[Dict[str, Any]] = Field(default_factory=list)
    filters: List[Dict[str, Any]] = Field(default_factory=list)
    condition: str
    spec_hash: str
    generated_at: datetime

    @classmethod
    def from_record(cls, record: DetectionSpecificationRecord) -> DetectionSpecificationDTO:
        return cls(
            id=record.id,
            generation_run_id=record.generation_run_id,
            title=record.title,
            validation_status=record.validation_status,
            validated_confidence=record.validated_confidence,
            attack_techniques=record.attack_techniques or [],
            log_source=record.log_source or {},
            selection_conditions=record.selection_conditions or [],
            filters=record.filters or [],
            condition=record.condition,
            spec_hash=record.spec_hash,
            generated_at=record.generated_at,
        )


class GenerationRunDTO(BaseModel):
    """DTO representing a generation run."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    ticket_id: str
    mode: str
    status: str
    current_stage: str
    research_checkpoint: str
    authoritative_case_id: Optional[str] = None
    generation_architecture: Optional[str] = None
    error_code: Optional[str] = None
    safe_error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None
    steps: List[GenerationStepDTO] = Field(default_factory=list)
    evidence_snapshot: Optional[EvidenceSnapshotDTO] = None
    detection_specification: Optional[DetectionSpecificationDTO] = None
    ticket_business_id: Optional[str] = None
    ticket_title: Optional[str] = None
    rule_id: Optional[str] = None
    logical_rule_id: Optional[str] = None
    rule_yaml: Optional[str] = None
    llm_provenance_status: str = "NOT_RECORDED"
    llm_provenance: Optional[Dict[str, Any]] = None
    evidence_lineage_status: str = "NOT_RECORDED"
    evidence_lineage: Optional[Dict[str, Any]] = None
    graph_triple_lineage: Optional[Dict[str, Any]] = None

    @classmethod
    def _extract_evidence_lineage(
        cls,
        step_list: List[GenerationStepRecord],
        evidence_snapshot: Optional[EvidenceSnapshotRecord],
    ) -> tuple[str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """Extract 6-stage evidence lineage from Stage 9/8 step metadata or snapshot; NOT_RECORDED for historical rows."""
        for stage_name in ("SPEC_VERIFIED", "DRAFT_GENERATED"):
            step = next((s for s in step_list if s.stage_name == stage_name), None)
            if step is not None and isinstance(step.step_metadata, dict):
                ev_lin = step.step_metadata.get("evidence_lineage")
                tr_lin = step.step_metadata.get("graph_triple_lineage")
                if isinstance(ev_lin, dict):
                    return "RECORDED", ev_lin, tr_lin if isinstance(tr_lin, dict) else None
        snap_json = getattr(evidence_snapshot, "summary_json", None) if evidence_snapshot else None
        if isinstance(snap_json, dict) and isinstance(snap_json.get("evidence_lineage"), dict):
            ev_lin = snap_json["evidence_lineage"]
            tr_lin = snap_json.get("graph_triple_lineage")
            return "RECORDED", ev_lin, tr_lin if isinstance(tr_lin, dict) else None
        return "NOT_RECORDED", None, None

    @classmethod
    def _extract_llm_provenance(
        cls, step_list: List[GenerationStepRecord]
    ) -> tuple[str, Optional[Dict[str, Any]]]:
        """Extract request-scoped LLM execution provenance from DRAFT_GENERATED step metadata cleanly."""
        draft_step = next((s for s in step_list if s.stage_name == "DRAFT_GENERATED"), None)
        if draft_step is None or not isinstance(draft_step.step_metadata, dict):
            return "NOT_RECORDED", None

        meta = draft_step.step_metadata
        tel = meta.get("provider_telemetry")
        if isinstance(tel, dict) and tel.get("invocation_id"):
            ext_verified = normalize_external_execution_verified(
                tel.get("external_execution_verified"),
                present=("external_execution_verified" in tel),
                telemetry=tel,
                require_telemetry_corroboration=True,
            )
            trusted_ext = normalize_bool_provenance(
                tel.get("provider_trusted_external"),
                present=("provider_trusted_external" in tel),
            )
            return "RECORDED", {
                "telemetry_schema_version": tel.get("telemetry_schema_version", "1.0"),
                "invocation_id": tel.get("invocation_id"),
                "generation_run_id": tel.get("generation_run_id"),
                "invocation_purpose": tel.get("invocation_purpose"),
                "provider_class": tel.get("provider_class"),
                "provider_vendor": tel.get("provider_vendor"),
                "provider_mode": tel.get("provider_mode"),
                "provider_trusted_external": trusted_ext,
                "provider_identity_source": tel.get("provider_identity_source"),
                "execution_origin": tel.get("execution_origin"),
                "transport_kind": tel.get("transport_kind"),
                "endpoint_classification": tel.get("endpoint_classification"),
                "effective_endpoint": tel.get("effective_endpoint"),
                "vendor_execution_provenance": tel.get("vendor_execution_provenance"),
                "scientific_eligibility": tel.get("scientific_eligibility"),
                "requested_model": tel.get("requested_model"),
                "runtime_model": tel.get("runtime_model"),
                "execution_status": tel.get("execution_status"),
                "external_execution_verified": ext_verified,
                "fingerprint_scope": tel.get("fingerprint_scope"),
                "request_fingerprint_sha256": tel.get("request_fingerprint_sha256"),
                "provider_request_id": tel.get("provider_request_id"),
                "attempt_count": tel.get("attempt_count"),
                "transport_dispatch_count": tel.get("transport_dispatch_count"),
                "transport_response_count": tel.get("transport_response_count"),
                "actual_external_dispatch_count": tel.get("actual_external_dispatch_count"),
                "external_response_count": tel.get("external_response_count"),
                "attempt_outcomes": tel.get("attempt_outcomes", []),
                "retry_reasons": tel.get("retry_reasons", []),
                "timeout_seconds": tel.get("timeout_seconds"),
                "http_status": tel.get("http_status"),
                "prompt_tokens": tel.get("prompt_tokens"),
                "completion_tokens": tel.get("completion_tokens"),
                "total_tokens": tel.get("total_tokens"),
                "latency_ms": tel.get("latency_ms"),
                "started_at_utc": tel.get("started_at_utc"),
                "completed_at_utc": tel.get("completed_at_utc"),
                "error_category": tel.get("error_category"),
                "sanitized_error_code": tel.get("sanitized_error_code"),
                "sanitized_error_message": tel.get("sanitized_error_message"),
            }
        # Legacy DB rows without WP02A.1 request-scoped provider telemetry: report honestly, never backfill
        return "NOT_RECORDED", None

    @classmethod
    def from_record(
        cls, record: GenerationRunRecord, steps: Optional[List[GenerationStepRecord]] = None
    ) -> GenerationRunDTO:
        step_list = steps if steps is not None else (record.steps or [])
        prov_status, prov_summary = cls._extract_llm_provenance(step_list)
        lin_status, ev_lin, tr_lin = cls._extract_evidence_lineage(step_list, record.evidence_snapshot)
        return cls(
            id=record.id,
            ticket_id=record.ticket_id,
            mode=record.mode,
            status=record.status,
            current_stage=record.current_stage,
            research_checkpoint=record.research_checkpoint,
            authoritative_case_id=getattr(record, "authoritative_case_id", None),
            generation_architecture=getattr(record, "generation_architecture", None),
            error_code=record.error_code,
            safe_error_message=record.safe_error_message,
            started_at=record.started_at,
            completed_at=record.completed_at,
            steps=[GenerationStepDTO.from_record(s) for s in step_list],
            evidence_snapshot=(
                EvidenceSnapshotDTO.from_record(record.evidence_snapshot)
                if record.evidence_snapshot
                else None
            ),
            detection_specification=(
                DetectionSpecificationDTO.from_record(record.detection_specification)
                if record.detection_specification
                else None
            ),
            llm_provenance_status=prov_status,
            llm_provenance=prov_summary,
            evidence_lineage_status=lin_status,
            evidence_lineage=ev_lin,
            graph_triple_lineage=tr_lin,
        )
