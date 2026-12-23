"""Pydantic schemas for Evidence Resolution and Phase 3 Scientific Trace."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Union
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field


class EvidenceDetailResponse(BaseModel):
    """Schema for global evidence resolution (GET /api/v1/evidence/{evidence_id})."""
    model_config = ConfigDict(extra="ignore")

    evidence_id: str
    source_dataset: str
    source_record_id: Optional[str] = None
    evidence_type: Optional[str] = None
    title: Optional[str] = None
    attack_technique_id: Optional[str] = None
    source_description: Optional[str] = None
    bounded_text_excerpt: Optional[str] = None
    source_url: Optional[str] = None
    source_revision: Optional[str] = None
    source_file_identifier: Optional[str] = None
    source_file_sha256: Optional[str] = None
    source_record_sha256: Optional[str] = None
    resolution_status: str


class RunScopedEvidenceResponse(EvidenceDetailResponse):
    """Schema for run-scoped evidence resolution (GET /api/v1/generation-runs/{run_id}/evidence/{evidence_id})."""
    model_config = ConfigDict(extra="ignore")

    run_id: str
    retrieval_status: str
    retrieval_rank: Optional[int] = None
    retrieval_score: Optional[float] = None
    exact_match_boost: Optional[float] = None
    bm25_score: Optional[float] = None
    dense_score: Optional[float] = None
    rrf_score: Optional[float] = None
    discovered_in_kg: bool = False
    fusion_selection_status: str
    included_in_context: bool = False
    prompt_injected: bool = False
    cited_in_spec: bool = False
    cited_selectors: List[str] = Field(default_factory=list)
    claim_support_status: str
    run_recorded_revision: Optional[str] = None


class RetrievalItemTrace(BaseModel):
    model_config = ConfigDict(extra="ignore")

    evidence_id: str
    rank: int
    source_dataset: str
    retrieval_score: float
    exact_match: bool
    exact_match_boost: float
    rrf_score: float
    bm25_score: Optional[float] = None
    dense_score: Optional[float] = None
    canonical_entity_id: Optional[str] = None
    source_url: Optional[str] = None
    title: Optional[str] = None
    bounded_excerpt: Optional[str] = None


class RetrievalSectionTrace(BaseModel):
    model_config = ConfigDict(extra="ignore")

    retrieval_status: str
    retrieved_count: int
    top_evidence_ids: List[str] = Field(default_factory=list)
    items: List[RetrievalItemTrace] = Field(default_factory=list)
    k_constant: int = 60
    w_bm25: float = 1.0
    w_dense: float = 1.0
    exact_boost_constant: float = 1.0


class KGUnselectedCandidate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    node_id: str
    label: str
    relationship: str
    reason: str


class KnowledgeGraphSectionTrace(BaseModel):
    model_config = ConfigDict(extra="ignore")

    kg_execution_status: str
    configured: bool
    runtime_available: bool
    traversal_executed: bool
    path_count: int
    edge_count: int
    bounded_hop_depth: int
    discovered_evidence_ids: List[str] = Field(default_factory=list)
    path_explanations: List[str] = Field(default_factory=list)
    traversed_edges: List[Dict[str, Any]] = Field(default_factory=list)
    unselected_candidates: List[KGUnselectedCandidate] = Field(default_factory=list)
    causal_independence_note: str


class ComponentAttribution(BaseModel):
    model_config = ConfigDict(extra="ignore")

    component_id: str
    component_type: str
    field: Optional[str] = None
    operator: Optional[str] = None
    value: Any = None
    cited_evidence_ids: List[str] = Field(default_factory=list)
    resolved_excerpts: List[Dict[str, Any]] = Field(default_factory=list)
    claim_support_status: str
    recorded_rationale: Optional[str] = None
    telemetry_mapping: Optional[str] = None


class EvidenceCoverageSummary(BaseModel):
    model_config = ConfigDict(extra="ignore")

    eligible_components_count: int
    cited_components_count: int
    resolved_citations_count: int
    claim_supported_count: int
    coverage_percentage: float


class Phase3ScientificTraceResponse(BaseModel):
    """Schema for comprehensive Phase 3 Scientific Trace (GET /api/v1/generation-runs/{run_id}/phase3-scientific-trace)."""
    model_config = ConfigDict(extra="ignore")

    run_id: str
    ticket_id: str
    ticket_business_id: Optional[str] = None
    ticket_title: Optional[str] = None
    mode: str
    run_status: str
    generation_architecture: str
    started_at: Optional[Union[str, datetime]] = None
    completed_at: Optional[Union[str, datetime]] = None
    total_duration_ms: Optional[int] = None

    incident_summary: Dict[str, Any]
    retrieval: RetrievalSectionTrace
    knowledge_graph: KnowledgeGraphSectionTrace
    fusion: Dict[str, Any]
    context: Dict[str, Any]
    llm_draft: Dict[str, Any]
    verified_specification: Optional[Dict[str, Any]] = None
    component_attributions: List[ComponentAttribution] = Field(default_factory=list)
    evidence_coverage_summary: EvidenceCoverageSummary
    prompt_provenance: Dict[str, Any]
    verification_handoff: Dict[str, Any]
    scientific_limitations: List[str] = Field(default_factory=list)
