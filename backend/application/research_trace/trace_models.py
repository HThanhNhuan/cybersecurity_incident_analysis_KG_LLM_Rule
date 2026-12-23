"""Pydantic data models for Research Integration Trace (Phase APP-3.6B).

Defines structured trace schemas across all 12 stages of detection generation:
- ST-1 (Ingestion & Normalization)
- ST-2 (Enrichment & ATT&CK Grounding)
- Retrieval (Hybrid CTI Retrieval & Ranking)
- Knowledge Graph (Runtime Graph Expansion & Traversal)
- Evidence Fusion (Dual-Channel Provenance-Preserving Fusion)
- Grounding Contract (Telemetry Schema Requirements)
- Context Assembly (Bounded Whitelisted LLM Context)
- LLM Draft (Draft Detection Specification)
- Validation (Deterministic Spec Verification)
- Sigma Compilation (Deterministic Rule Compilation)
- pySigma Conformance (External Conformance Verification)
- Lifecycle / Completion (RULE_READY or Safe Failure)

Scientific Boundary:
- Zero private chain-of-thought, zero model reasoning, zero API keys.
- Zero evaluation ground-truth contamination.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ST1Trace(BaseModel):
    """Factual outputs from Stage 2 (TICKET_INGESTED - ST-1)."""
    model_config = ConfigDict(extra="ignore")

    quality_gate_result: Dict[str, Any] = Field(default_factory=dict)
    observable_count: int = Field(default=0)
    observable_types: List[str] = Field(default_factory=list)
    normalized_observable_summaries: List[Dict[str, Any]] = Field(default_factory=list)
    severity: str = Field(default="medium")


class ST2Trace(BaseModel):
    """Factual outputs from Stage 3 (ENRICHMENT_COMPLETED - ST-2)."""
    model_config = ConfigDict(extra="ignore")

    canonical_entity_ids: List[str] = Field(default_factory=list)
    attack_technique_ids: List[str] = Field(default_factory=list)
    query_text: Optional[str] = Field(default=None)
    grounded_reference_count: int = Field(default=0)
    enrichment_status: str = Field(default="NOT_AVAILABLE")


class RetrievalEvidenceItemTrace(BaseModel):
    """Detailed trace item for a single retrieved evidence record."""
    model_config = ConfigDict(extra="ignore")

    evidence_id: str = Field(...)
    source_dataset: Optional[str] = Field(default=None)
    source_uri: Optional[str] = Field(default=None)
    retrieval_score: Optional[float] = Field(default=None)
    canonical_entity_id: Optional[str] = Field(default=None)
    rank: Optional[int] = Field(default=None)
    exact_match: Optional[bool] = Field(default=None)
    bm25_score: Optional[float] = Field(default=None)
    dense_score: Optional[float] = Field(default=None)
    rrf_score: Optional[float] = Field(default=None)


class RetrievalTrace(BaseModel):
    """Factual outputs from Stage 4 (RETRIEVAL_COMPLETED - Hybrid Retrieval)."""
    model_config = ConfigDict(extra="ignore")

    retrieval_status: str = Field(default="NOT_AVAILABLE")
    retrieved_count: int = Field(default=0)
    top_evidence_ids: List[str] = Field(default_factory=list)
    evidence_items: List[RetrievalEvidenceItemTrace] = Field(default_factory=list)


class TraversedEdgeTrace(BaseModel):
    """A safe operational edge traversed during Knowledge Graph expansion."""
    model_config = ConfigDict(extra="ignore")

    source_node: str = Field(...)
    relation: str = Field(...)
    target_node: str = Field(...)


class KnowledgeGraphTrace(BaseModel):
    """Factual outputs from Stage 5 (KG_COMPLETED - Runtime Knowledge Graph)."""
    model_config = ConfigDict(extra="ignore")

    kg_execution_status: str = Field(default="NOT_AVAILABLE_FLAT_RETRIEVAL")
    seed_ids: List[str] = Field(default_factory=list)
    candidate_node_ids: List[str] = Field(default_factory=list)
    discovered_evidence_ids: List[str] = Field(default_factory=list)
    path_count: int = Field(default=0)
    edge_count: int = Field(default=0)
    bounded_hop_depth: Optional[int] = Field(default=0)
    path_explanations: List[str] = Field(default_factory=list)
    traversed_edges: List[TraversedEdgeTrace] = Field(default_factory=list)
    prospective_quarantine_status: Optional[str] = Field(default=None)
    prospective_evaluation_eligible: Optional[bool] = Field(default=None)
    blocked_stats: Dict[str, int] = Field(default_factory=dict)


class FusionTrace(BaseModel):
    """Factual outputs from Stage 6 (FUSION_COMPLETED - Evidence Fusion)."""
    model_config = ConfigDict(extra="ignore")

    fusion_status: str = Field(default="NOT_AVAILABLE")
    bundle_id: Optional[str] = Field(default=None)
    bundle_hash: Optional[str] = Field(default=None)
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    secondary_evidence_ids: List[str] = Field(default_factory=list)
    conflict_information: Optional[Dict[str, Any]] = Field(default=None)
    candidate_count: int = Field(default=0)
    selected_evidence_count: int = Field(default=0)
    provenance_summaries: List[Dict[str, Any]] = Field(default_factory=list)
    selected_evidence_ids_by_origin: Optional[Dict[str, List[str]]] = Field(default=None)
    excluded_candidates: List[Dict[str, Any]] = Field(default_factory=list)
    graph_context_selected_triples: List[Dict[str, Any]] = Field(default_factory=list)


class GroundingTrace(BaseModel):
    """Factual outputs from Grounding Contract Adapter."""
    model_config = ConfigDict(extra="ignore")

    grounding_status: str = Field(default="NOT_AVAILABLE")
    required_fields: List[str] = Field(default_factory=list)
    required_log_sources: List[str] = Field(default_factory=list)


class ContextTrace(BaseModel):
    """Factual outputs from Stage 7 (CONTEXT_BUILT - Context Assembly)."""
    model_config = ConfigDict(extra="ignore")

    context_status: str = Field(default="NOT_AVAILABLE")
    evidence_bundle_id: Optional[str] = Field(default=None)
    included_evidence_ids: List[str] = Field(default_factory=list)
    selected_evidence_ids: List[str] = Field(default_factory=list)
    context_selected_evidence_ids: List[str] = Field(default_factory=list)
    prompt_injected_evidence_ids: List[str] = Field(default_factory=list)
    kg_triples_injected_count: Optional[int] = Field(default=None)
    kg_prompt_injection_status: str = Field(default="KG_PROMPT_INJECTION_NOT_RECORDED")
    context_fingerprint: Optional[str] = Field(default=None)
    context_object_sha256: Optional[str] = Field(default=None)
    prompt_serialized_sha256: Optional[str] = Field(default=None)
    prompt_text_sha256: Optional[str] = Field(default=None)
    token_budget_estimate: Optional[str] = Field(default=None)
    included_attack_techniques: List[str] = Field(default_factory=list)
    required_fields: List[str] = Field(default_factory=list)
    required_log_sources: List[str] = Field(default_factory=list)
    platforms: List[str] = Field(default_factory=list)
    evidence_item_count: int = Field(default=0)
    bounded_token_estimate: str = Field(default="NOT_AVAILABLE")
    context_truncation_diagnostics: Dict[str, Any] = Field(default_factory=dict)
    context_budget: Dict[str, Any] = Field(default_factory=dict)
    context_evidence_items: List[Dict[str, Any]] = Field(default_factory=list)
    included_evidence_ids_by_origin: Optional[Dict[str, List[str]]] = Field(default=None)
    included_graph_triples: List[Dict[str, Any]] = Field(default_factory=list)
    excluded_evidence_items: List[Dict[str, Any]] = Field(default_factory=list)
    excluded_graph_items: List[Dict[str, Any]] = Field(default_factory=list)


class LLMDraftTrace(BaseModel):
    """Factual outputs from Stage 8 (DRAFT_GENERATED - Detection Spec Drafting)."""
    model_config = ConfigDict(extra="ignore")

    draft_status: str = Field(default="NOT_AVAILABLE")
    provider_class: str = Field(default="None")
    provider_mode: str = Field(default="NOT_AVAILABLE")  # CONTROLLED_TEST_PROVIDER, EXTERNAL_LIVE_PROVIDER, or NOT_AVAILABLE
    model_identifier: Optional[str] = Field(default=None)
    draft_generated: bool = Field(default=False)
    draft_title: Optional[str] = Field(default=None)
    draft_sha256: Optional[str] = Field(default=None)
    context_fingerprint: Optional[str] = Field(default=None)
    prompt_serialized_sha256: Optional[str] = Field(default=None)
    prompt_text_sha256: Optional[str] = Field(default=None)
    system_prompt_sha256: Optional[str] = Field(default=None)
    user_prompt_sha256: Optional[str] = Field(default=None)
    prompt_capture_status: str = Field(default="NOT_RECORDED")
    system_prompt_char_count: Optional[int] = Field(default=None)
    user_prompt_char_count: Optional[int] = Field(default=None)
    persisted_system_prompt_text: Optional[str] = Field(default=None)
    persisted_user_prompt_text: Optional[str] = Field(default=None)
    prompt_injected_evidence_ids: List[str] = Field(default_factory=list)
    prompt_evidence_body_included_ids: List[str] = Field(default_factory=list)
    draft_artifact_type: str = Field(default="PARSED_NORMALIZED_SPECIFICATION_DRAFT")
    raw_provider_response_captured: bool = Field(default=False)
    draft_schema_version: str = Field(default="1.0")
    draft_evidence_ids: List[str] = Field(default_factory=list)
    draft_attack_technique_ids: List[str] = Field(default_factory=list)
    draft: Optional[Dict[str, Any]] = Field(default=None, description="Structured unverified draft proposed by LLM before validation")
    ui_derived_concise_objective: Optional[str] = Field(default=None)
    objective_summary_origin: str = Field(default="UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT")
    draft_condition_grounding: List[Dict[str, Any]] = Field(default_factory=list)
    validation_status: Optional[str] = Field(default=None)
    verified_spec_id: Optional[str] = Field(default=None)
    provider_telemetry_status: str = Field(default="NOT_RECORDED")
    invocation_id: Optional[str] = Field(default=None)
    provider_trusted_external: Optional[bool] = Field(default=None)
    provider_identity_source: Optional[str] = Field(default=None)
    provider_identity_verification: Optional[str] = Field(default=None)
    execution_origin: Optional[str] = Field(default=None)
    transport_kind: Optional[str] = Field(default=None)
    endpoint_classification: Optional[str] = Field(default=None)
    effective_endpoint: Optional[str] = Field(default=None)
    vendor_execution_provenance: Optional[str] = Field(default=None)
    scientific_eligibility: Optional[str] = Field(default=None)
    requested_model: Optional[str] = Field(default=None)
    runtime_model: Optional[str] = Field(default=None)
    execution_status: Optional[str] = Field(default=None)
    external_execution_verified: Optional[bool] = Field(default=None)
    fingerprint_scope: Optional[str] = Field(default=None)
    request_fingerprint_sha256: Optional[str] = Field(default=None)
    provider_request_id: Optional[str] = Field(default=None)
    attempt_count: Optional[int] = Field(default=None)
    transport_dispatch_count: Optional[int] = Field(default=None)
    transport_response_count: Optional[int] = Field(default=None)
    actual_external_dispatch_count: Optional[int] = Field(default=None)
    external_response_count: Optional[int] = Field(default=None)
    http_status: Optional[int] = Field(default=None)
    prompt_tokens: Optional[int] = Field(default=None)
    completion_tokens: Optional[int] = Field(default=None)
    total_tokens: Optional[int] = Field(default=None)
    sanitized_error_code: Optional[str] = Field(default=None)
    sanitized_error_message: Optional[str] = Field(default=None)
    provider_telemetry: Optional[Dict[str, Any]] = Field(default=None)
    citation_status: Optional[str] = Field(default=None)
    cited_evidence_ids_by_origin: Optional[Dict[str, List[str]]] = Field(default=None)
    unknown_cited_evidence_ids: List[str] = Field(default_factory=list)
    prompt_exposure_verification: Optional[Dict[str, Any]] = Field(default=None)

    @field_validator("external_execution_verified", "provider_trusted_external", mode="before")
    @classmethod
    def _reject_lax_bool_coercion(cls, value: Any) -> Optional[bool]:
        if value is None:
            return None
        if isinstance(value, bool):
            return value
        return False


class ValidationTrace(BaseModel):
    """Factual outputs from Stage 9 (SPEC_VERIFIED - Deterministic Validation)."""
    model_config = ConfigDict(extra="ignore")

    validation_status: str = Field(default="NOT_AVAILABLE")
    confidence: Optional[float] = Field(default=None)
    validation_issue_count: int = Field(default=0)
    public_validation_reasons: List[str] = Field(default_factory=list)
    field_decisions: List[Dict[str, Any]] = Field(default_factory=list)
    allowed_schema: Dict[str, Any] = Field(default_factory=dict)
    applied_constraints: List[Dict[str, Any]] = Field(default_factory=list)
    failure_category: Optional[str] = Field(default=None)
    sigma_compilation_blocked: bool = Field(default=False)
    verified_specification: Optional[Dict[str, Any]] = Field(default=None)
    verified_spec_id: Optional[str] = Field(default=None, description="UUID of the authoritative verified DetectionSpecificationRecord")
    claim_attribution_result: Optional[Dict[str, Any]] = Field(default=None)


class RevisionTrace(BaseModel):
    """Subordinate Stage 8/9 revision history (APP-4.4C-SUP). Not a canonical pipeline stage."""
    model_config = ConfigDict(extra="ignore")

    revision_status: str = Field(default="REVISION_NOT_RECORDED")
    policy: Optional[str] = Field(default=None)
    revision_session_id: Optional[str] = Field(default=None)
    original_draft_id: Optional[str] = Field(default=None)
    original_draft_sha256: Optional[str] = Field(default=None)
    final_draft_sha256: Optional[str] = Field(default=None)
    attempt_count: int = Field(default=0)
    stop_reason: Optional[str] = Field(default=None)
    final_status: Optional[str] = Field(default=None)
    attempts: List[Dict[str, Any]] = Field(default_factory=list)


class SigmaTrace(BaseModel):
    """Factual outputs from Stage 10 (RULE_COMPILED - Deterministic Sigma Compiler)."""
    model_config = ConfigDict(extra="ignore")

    rule_id: Optional[str] = Field(default=None)
    logical_rule_id: Optional[str] = Field(default=None)
    version: Optional[int] = Field(default=None)
    status: Optional[str] = Field(default=None)
    sigma_title: Optional[str] = Field(default=None)
    sigma_level: Optional[str] = Field(default=None)
    sigma_logsource: Optional[Dict[str, Any]] = Field(default=None)
    rule_artifact_path: Optional[str] = Field(default=None)


class ConformanceTrace(BaseModel):
    """Factual outputs from Stage 11 (RULE_VALIDATED - pySigma Conformance)."""
    model_config = ConfigDict(extra="ignore")

    external_validation_status: str = Field(default="NOT_AVAILABLE")
    parser_status: str = Field(default="NOT_AVAILABLE")
    schema_status: str = Field(default="NOT_AVAILABLE")
    error_count: int = Field(default=0)
    warning_count: int = Field(default=0)


class FailureTrace(BaseModel):
    """Diagnostic details for failed generation runs."""
    model_config = ConfigDict(extra="ignore")

    last_completed_stage: Optional[str] = Field(default=None)
    failed_stage: Optional[str] = Field(default=None)
    public_error_code: Optional[str] = Field(default=None)
    public_reason: Optional[str] = Field(default=None)


class ResearchIntegrationTrace(BaseModel):
    """Top-level provenance and execution trace for a single generation run."""
    model_config = ConfigDict(extra="ignore")

    trace_version: str = Field(default="1.0.0")
    generation_run_id: str = Field(...)
    ticket_id: str = Field(...)
    mode: str = Field(...)
    generation_architecture: str = Field(...)
    generation_run_status: str = Field(...)
    created_at: str = Field(...)

    st1: ST1Trace = Field(default_factory=ST1Trace)
    st2: ST2Trace = Field(default_factory=ST2Trace)
    retrieval: RetrievalTrace = Field(default_factory=RetrievalTrace)
    knowledge_graph: KnowledgeGraphTrace = Field(default_factory=KnowledgeGraphTrace)
    fusion: FusionTrace = Field(default_factory=FusionTrace)
    grounding: GroundingTrace = Field(default_factory=GroundingTrace)
    context: ContextTrace = Field(default_factory=ContextTrace)
    llm_draft: LLMDraftTrace = Field(default_factory=LLMDraftTrace)
    validation: ValidationTrace = Field(default_factory=ValidationTrace)
    revision: RevisionTrace = Field(default_factory=RevisionTrace)
    sigma: SigmaTrace = Field(default_factory=SigmaTrace)
    conformance: ConformanceTrace = Field(default_factory=ConformanceTrace)
    failure: Optional[FailureTrace] = Field(default=None)
    evidence_lineage_status: str = Field(default="NOT_RECORDED")
    evidence_lineage: Optional[Dict[str, Any]] = Field(default=None)
    graph_triple_lineage: Optional[Dict[str, Any]] = Field(default=None)

