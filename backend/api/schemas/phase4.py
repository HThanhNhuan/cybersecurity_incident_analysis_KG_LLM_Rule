"""Pydantic schemas for AW-06 Phase 4 Scientific Evidence and Telemetry APIs."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ConstraintDefinition(BaseModel):
    """Catalog entry for deterministic specification validation constraints."""
    constraint_id: str
    name: str
    description: str
    authoritative_source: str


class DerivedConstraintDiagnostic(BaseModel):
    """Specific diagnostic failure mapped to a constraint from persisted messages."""
    constraint_id: str
    name: str
    decision: str = "FAIL"
    evidence_tag: str = "DERIVED"
    extracted_message: str


class Stage9DiagnosticsResponse(BaseModel):
    """Run-scoped verification diagnostics for Stage 9 (SPEC_VERIFIED)."""
    generation_run_id: str
    ticket_id: Optional[str] = None
    stage_status: str
    execution_mode: Optional[str] = None
    duration_ms: Optional[int] = None
    validation_status: Optional[str] = None
    recorded_validated_confidence: Optional[float] = None
    recalculated_validated_confidence: Optional[float] = None
    confidence_formula_branch: Optional[str] = None
    confidence_factor_decomposition: Optional[Dict[str, Any]] = None
    validation_messages: List[str] = Field(default_factory=list)
    canonical_constraint_catalog: List[ConstraintDefinition] = Field(default_factory=list)
    criterion_telemetry_availability: str = "NOT_RECORDED"
    derived_constraint_diagnostics: List[DerivedConstraintDiagnostic] = Field(default_factory=list)
    field_decisions: Optional[List[Dict[str, Any]]] = None
    compilation_gate_decision: str
    criterion_traces: Optional[List[Dict[str, Any]]] = None
    confidence_trace: Optional[Dict[str, Any]] = None
    evidence_classification: str = "HISTORICALLY_RECORDED"
    scientific_notice: str


class PredicateTransformationAlignment(BaseModel):
    """Alignment between specification predicate and compiled Sigma YAML predicate."""
    component_id: str
    component_type: str  # "selection" or "filter"
    field: str
    spec_operator: str
    sigma_modifier: Optional[str] = None
    spec_value: Any
    compiled_sigma_predicate: Dict[str, Any]
    aligned_spl_token: Optional[str] = None
    spl_alignment_status: str  # "OPERATOR_WILDCARD_MATCH", "EXACT_TOKEN_MATCH", "UNRESOLVED", etc.
    evidence_ids: List[str] = Field(default_factory=list)


class SpecificationToSigmaTraceResponse(BaseModel):
    """Trace showing transformation from verified specification to Sigma YAML and target SPL."""
    generation_run_id: Optional[str] = None
    detection_specification_id: Optional[str] = None
    rule_record_id: Optional[str] = None
    yaml_rule_id: Optional[str] = None
    logical_rule_id: Optional[str] = None
    rule_version: Optional[int] = None
    specification_status: str  # "PERSISTED", "REJECTED_UNPERSISTED", "FROZEN_RECORDED", "NOT_AVAILABLE"
    specification_title: Optional[str] = None
    sigma_yaml: Optional[str] = None
    translated_spl: Optional[str] = None
    predicate_alignments: List[PredicateTransformationAlignment] = Field(default_factory=list)
    boolean_condition_comparison: Dict[str, Any] = Field(default_factory=dict)
    logsource_mapping: Optional[Dict[str, Any]] = None
    attack_tag_mapping: List[Dict[str, str]] = Field(default_factory=list)
    compiler_metadata: Optional[Dict[str, Any]] = None
    compiler_version: Optional[str] = None
    condition_mapping: Optional[Dict[str, Any]] = None
    alignment_provenance: str = "DERIVED_STRUCTURAL_ALIGNMENT"
    semantic_equivalence_disclaimer: str


class ConformanceDimensionDetail(BaseModel):
    """Detailed verification outcome for an individual conformance dimension."""
    dimension_number: int
    dimension_name: str
    tool_invoked: str
    evaluation_scope: str  # "INDEPENDENT_PARSER", "INTERNAL_AST_CHECK", "TARGET_ADAPTER"
    status: str  # "PASS", "FAIL", "SKIPPED", "NOT_RECORDED"
    provenance_reference: str
    details: Optional[Dict[str, Any]] = None


class RuleConformanceEvidenceResponse(BaseModel):
    """Five-dimensional conformance and translation evidence for a detection rule."""
    rule_id: str
    generation_run_id: Optional[str] = None
    logical_rule_id: Optional[str] = None
    conformance_status: str
    recorded_step_duration_ms: Optional[int] = None
    timing_attribution_note: str
    dimensions: List[ConformanceDimensionDetail] = Field(default_factory=list)
    validation_issues: List[Dict[str, Any]] = Field(default_factory=list)
    target_backend: str = "splunk"
    pipeline: str = "sysmon"
    toolchain_versions: Optional[Dict[str, str]] = None
    timing_breakdown_ms: Optional[Dict[str, float]] = None
    translated_query: Optional[str] = None
    translation_execution_notice: str


class InlineYamlIntegrity(BaseModel):
    """Integrity check for inline database YAML text."""
    present: bool
    recomputed_sha256: Optional[str] = None
    stored_sha256: Optional[str] = None
    hash_match: Optional[bool] = None
    byte_count: Optional[int] = None
    encoding: str = "utf-8"


class PhysicalArtifactIntegrity(BaseModel):
    """Integrity check for physical filesystem artifact file."""
    path_configured: Optional[str] = None
    is_allowed_root: bool = False
    physical_file_exists: bool = False
    recomputed_sha256: Optional[str] = None
    stored_sha256: Optional[str] = None
    hash_match: Optional[bool] = None
    byte_count: Optional[int] = None
    error: Optional[str] = None


class ArtifactIntegrityResponse(BaseModel):
    """Cryptographic hash and artifact integrity verification result."""
    rule_id: str
    logical_rule_id: Optional[str] = None
    version: Optional[int] = None
    generation_run_id: Optional[str] = None
    stored_sha256: Optional[str] = None
    storage_backend: Optional[str] = None
    lifecycle_state: Optional[str] = None
    inline_yaml_integrity: InlineYamlIntegrity
    physical_artifact_integrity: PhysicalArtifactIntegrity
    overall_integrity_status: str  # "VERIFIED_MATCH", "MISMATCH", "MISSING_ARTIFACT", "MISSING_STORED_HASH", "NOT_APPLICABLE"
    immutability_notice: str
