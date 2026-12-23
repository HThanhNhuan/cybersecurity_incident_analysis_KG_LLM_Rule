"""Data Models for Phase EF-1: Provenance-Aware Evidence Fusion.

Defines schemas for:
- EvidenceBundle (top-level aggregate container)
- FusedEvidenceItem (fused, scored, deduplicated evidence candidate)
- GraphContextItem (runtime-safe graph traversal context)
- DetectionContext (grounded ATT&CK techniques, tactics, analytics, log sources)
- ProvenanceSummary (source catalogs, revisions, counts, anti-leakage assertions)
- TicketSummary (normalized representation of runtime ticket input)

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase EF-1)
"""

from __future__ import annotations

from enum import Enum
import re
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, field_validator

TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)


class CandidateOrigin(str, Enum):
    """Origin path of a candidate evidence item in the fusion pipeline."""
    FLAT = "FLAT"
    GRAPH_DISCOVERED = "GRAPH_DISCOVERED"
    DUAL = "DUAL"


class GraphContextOrigin(str, Enum):
    """Origin nature of a graph context item in the evidence bundle."""
    METHOD_D_TRAVERSAL = "METHOD_D_TRAVERSAL"
    LOCAL_SUPPORTING_CONTEXT = "LOCAL_SUPPORTING_CONTEXT"


class ScoreTrace(BaseModel):
    """Transparent explainability trace for the deterministic fusion score."""
    model_config = ConfigDict(extra="forbid")

    w_retrieval: float = Field(..., description="Weight assigned to normalized retrieval score.")
    w_graph: float = Field(..., description="Weight assigned to normalized graph relevance score.")
    w_source: float = Field(..., description="Weight assigned to source reliability score.")
    w_ticket: float = Field(..., description="Weight assigned to ticket match score.")

    raw_retrieval_score: float = Field(default=0.0, description="Raw input retrieval score.")
    norm_retrieval_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Normalized retrieval score.")
    raw_graph_score: float = Field(default=0.0, description="Raw input graph relevance score.")
    norm_graph_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Normalized graph score.")
    source_reliability_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Source reliability score.")
    ticket_match_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Ticket match score.")

    component_retrieval: float = Field(default=0.0, description="w_retrieval * norm_retrieval_score.")
    component_graph: float = Field(default=0.0, description="w_graph * norm_graph_score.")
    component_source: float = Field(default=0.0, description="w_source * source_reliability_score.")
    component_ticket: float = Field(default=0.0, description="w_ticket * ticket_match_score.")
    final_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Weighted sum of components.")


class FusedEvidenceItem(BaseModel):
    """Fused, deduplicated evidence candidate with dual-channel attribution."""
    model_config = ConfigDict(extra="allow")

    evidence_id: str = Field(..., description="Unique deterministic evidence identifier.")
    source: str = Field(..., description="Evidence source catalog (e.g. mitre_attack, cti_realm, digitalside).")
    source_record_id: Optional[str] = Field(default=None, description="Identifier of the record within the source catalog.")
    evidence_type: str = Field(..., description="Ontological type of the evidence.")
    evidence_role: Optional[str] = Field(default=None, description="Epistemological role of the evidence.")

    raw_value: str = Field(..., description="Original raw value or statement.")
    normalized_value: Optional[str] = Field(default=None, description="Normalized canonical value representation.")
    context: Optional[str] = Field(default=None, description="Narrative or structural context.")

    retrieval_rank: Optional[int] = Field(default=None, description="Original 1-based rank from flat retrieval.")
    retrieval_method: Optional[str] = Field(default=None, description="Retriever method (e.g. hybrid_rrf, exact_match).")
    retrieval_score: float = Field(default=0.0, description="Input retrieval score (fused or raw).")

    graph_relevance_score: float = Field(default=0.0, description="Relevance score assigned by graph traversal scorer.")
    graph_hops: Optional[int] = Field(default=None, description="Shortest hop distance from seed evidence.")
    graph_path: List[str] = Field(default_factory=list, description="Graph path strings tracing discovery.")
    graph_relations: List[str] = Field(default_factory=list, description="Relation predicates along graph discovery path.")

    source_reliability_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Policy-defined source reliability.")
    ticket_match_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Deterministic ticket-to-evidence match signal.")

    final_fusion_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Deterministic final fusion score.")

    candidate_origin: CandidateOrigin = Field(..., description="Channel origin: FLAT, GRAPH_DISCOVERED, or DUAL.")

    provenance: Dict[str, Any] = Field(default_factory=dict, description="Complete source provenance metadata.")
    quality_flags: List[str] = Field(default_factory=list, description="Quality flags on the evidence item.")
    supporting_entity_ids: List[str] = Field(default_factory=list, description="Canonical entity IDs supporting this item.")
    supporting_technique_ids: List[str] = Field(default_factory=list, description="ATT&CK technique IDs associated with this item.")

    score_trace: Dict[str, Any] = Field(default_factory=dict, description="Transparent score breakdown and weights.")


class GraphContextItem(BaseModel):
    """A runtime-safe graph edge providing relational context to the bundle."""
    model_config = ConfigDict(extra="allow")

    source_node_id: str = Field(..., description="Subject node ID.")
    relation_type: str = Field(..., description="Knowledge Graph edge predicate.")
    target_node_id: str = Field(..., description="Object node ID.")
    hop: int = Field(default=1, ge=1, description="Hop level from origin seed.")
    graph_scope: str = Field(..., description="Graph scope (strictly OPERATIONAL or REFERENCE).")
    confidence_tier: str = Field(..., description="Edge confidence tier (e.g. DETERMINISTIC, STRONG).")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Edge confidence weight.")
    provenance: Dict[str, Any] = Field(default_factory=dict, description="Edge provenance details.")
    path_id: Optional[str] = Field(default=None, description="Optional path identifier.")
    path_order: Optional[int] = Field(default=None, description="Order of traversal along path.")
    context_origin: GraphContextOrigin = Field(
        default=GraphContextOrigin.LOCAL_SUPPORTING_CONTEXT,
        description="Whether this edge was traversed during Method D or harvested as local supporting context."
    )

    @field_validator("graph_scope")
    @classmethod
    def validate_no_evaluation_scope(cls, v: str) -> str:
        if v.upper() == "EVALUATION_ONLY":
            raise ValueError("GraphScope.EVALUATION_ONLY edges are strictly forbidden in runtime GraphContextItem.")
        return v


class DetectionContext(BaseModel):
    """Grounded ATT&CK, telemetry, and analytic context for downstream detection specification."""
    model_config = ConfigDict(extra="allow")

    attack_techniques: List[str] = Field(default_factory=list, description="Grounded MITRE ATT&CK technique IDs (e.g. T1548, T1548.001).")
    attack_technique_names: Dict[str, str] = Field(default_factory=dict, description="Mapping from ATT&CK technique ID to official name.")
    attack_tactics: List[str] = Field(default_factory=list, description="Grounded MITRE ATT&CK tactic IDs or names.")
    detection_strategies: List[str] = Field(default_factory=list, description="Detection strategy concepts grounded in graph.")
    analytics: List[str] = Field(default_factory=list, description="Analytic identifiers (e.g. CAR, Sigma rule names).")
    required_log_sources: List[str] = Field(default_factory=list, description="Grounded log source requirements.")
    required_fields: List[str] = Field(default_factory=list, description="Field names required for telemetry matching.")
    observable_types: List[str] = Field(default_factory=list, description="Observable types present in query ticket.")
    platforms: List[str] = Field(default_factory=list, description="Target platforms (e.g. Windows, Linux, Kubernetes).")
    supporting_evidence_ids: List[str] = Field(default_factory=list, description="IDs of evidence records supporting context.")

    attack_technique_support: Dict[str, List[str]] = Field(default_factory=dict, description="Technique ID -> supporting evidence IDs.")
    attack_tactic_support: Dict[str, List[str]] = Field(default_factory=dict, description="Tactic -> supporting evidence IDs.")
    detection_strategy_support: Dict[str, List[str]] = Field(default_factory=dict, description="Strategy -> supporting evidence IDs.")
    analytic_support: Dict[str, List[str]] = Field(default_factory=dict, description="Analytic -> supporting evidence IDs.")
    log_source_support: Dict[str, List[str]] = Field(default_factory=dict, description="Log source -> supporting evidence IDs.")

    @field_validator("attack_techniques")
    @classmethod
    def validate_attack_technique_ids_only(cls, techniques: List[str]) -> List[str]:
        for t in techniques:
            if not TECHNIQUE_ID_PATTERN.match(t.strip()):
                raise ValueError(
                    f"DetectionContext.attack_techniques must contain MITRE ATT&CK IDs only (e.g. T1548, T1059.001), got '{t}'."
                )
        return [t.strip().upper() for t in techniques]


class ProvenanceSummary(BaseModel):
    """Integrity and provenance summary across all evidence and graph items in the bundle."""
    model_config = ConfigDict(extra="allow")

    evidence_sources: List[str] = Field(default_factory=list, description="Unique source catalogs referenced in bundle.")
    source_record_ids: List[str] = Field(default_factory=list, description="Unique source record identifiers.")
    source_revisions: List[str] = Field(default_factory=list, description="Source catalog revisions or commit digests.")
    evidence_count_by_source: Dict[str, int] = Field(default_factory=dict, description="Count of evidence items per source.")
    evidence_count_by_role: Dict[str, int] = Field(default_factory=dict, description="Count of evidence items per role.")
    graph_relation_count: Dict[str, int] = Field(default_factory=dict, description="Count of graph context items per relation.")
    graph_scopes_used: List[str] = Field(default_factory=list, description="Graph scopes appearing in graph context.")
    confidence_tiers_used: List[str] = Field(default_factory=list, description="Edge confidence tiers appearing in graph context.")
    benchmark_ground_truth_present: bool = Field(
        default=False,
        description="Runtime assertion: MUST remain False. True indicates fatal evaluation leakage.",
    )

    @field_validator("benchmark_ground_truth_present")
    @classmethod
    def validate_no_benchmark_ground_truth(cls, v: bool) -> bool:
        if v:
            raise ValueError("benchmark_ground_truth_present=True is strictly forbidden in runtime EvidenceBundle.")
        return v


class TicketSummary(BaseModel):
    """Normalized summary of the query SecurityTicket."""
    model_config = ConfigDict(extra="allow")

    ticket_id: str = Field(..., description="Originating SecurityTicket identifier.")
    title: str = Field(default="", description="Ticket title or incident summary.")
    description: str = Field(default="", description="Detailed narrative description or prompt.")
    observables: List[Dict[str, Any]] = Field(default_factory=list, description="Extracted IoCs and observables.")
    tags: List[str] = Field(default_factory=list, description="Categorization tags.")
    severity: Optional[str] = Field(default=None, description="Reported severity if available.")
    source: Optional[str] = Field(default=None, description="Ingestion source or sensor channel.")


class EvidenceBundle(BaseModel):
    """Complete, provenance-preserving evidence bundle for downstream LLM detection engineering."""
    model_config = ConfigDict(extra="allow")

    bundle_id: str = Field(..., description="Deterministic UUIDv5 uniquely identifying this fused bundle.")
    ticket_id: str = Field(..., description="ID of the SecurityTicket for which evidence was fused.")
    generated_at: str = Field(..., description="ISO 8601 UTC timestamp of bundle creation.")
    schema_version: str = Field(default="1.0", description="Evidence bundle schema specification version.")
    ticket_summary: TicketSummary = Field(..., description="Normalized summary of the originating ticket.")
    observables: List[Dict[str, Any]] = Field(default_factory=list, description="Observables from ticket.")
    attack_techniques: List[str] = Field(default_factory=list, description="Top-level grounded attack techniques.")
    supporting_evidence: List[FusedEvidenceItem] = Field(default_factory=list, description="Ranked, deduplicated evidence.")
    graph_context: List[GraphContextItem] = Field(default_factory=list, description="Runtime-safe graph relational context.")
    detection_context: DetectionContext = Field(default_factory=DetectionContext, description="Structured detection grounding.")
    provenance_summary: ProvenanceSummary = Field(default_factory=ProvenanceSummary, description="Provenance and anti-leakage audit.")
    fusion_metadata: Dict[str, Any] = Field(default_factory=dict, description="Metadata regarding fusion execution and parameters.")

    def get_evidence_ids(self) -> List[str]:
        """Return list of supporting evidence IDs in ranked order."""
        return [item.evidence_id for item in self.supporting_evidence]

    def get_candidate_origins(self) -> Dict[str, int]:
        """Return count distribution of candidate origins."""
        counts = {"FLAT": 0, "GRAPH_DISCOVERED": 0, "DUAL": 0}
        for item in self.supporting_evidence:
            counts[item.candidate_origin.value] = counts.get(item.candidate_origin.value, 0) + 1
        return counts

    def get_traversed_graph_context(self) -> List[GraphContextItem]:
        """Return graph context edges that were traversed during Method D expansion."""
        return [item for item in self.graph_context if item.context_origin == GraphContextOrigin.METHOD_D_TRAVERSAL]

    def get_local_supporting_context(self) -> List[GraphContextItem]:
        """Return graph context edges harvested from local supporting neighborhood."""
        return [item for item in self.graph_context if item.context_origin == GraphContextOrigin.LOCAL_SUPPORTING_CONTEXT]

