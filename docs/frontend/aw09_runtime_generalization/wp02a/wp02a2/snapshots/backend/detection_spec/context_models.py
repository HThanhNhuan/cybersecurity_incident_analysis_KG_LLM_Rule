"""Context Models for Bounded LLM Detection Generation (Phase LLM-1)."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ContextEvidenceItem(BaseModel):
    """Safe, bounded evidence representation for LLM context."""
    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(..., description="Unique deterministic evidence identifier.")
    evidence_role: Optional[str] = Field(default=None, description="Epistemological role of evidence.")
    evidence_type: str = Field(..., description="Ontological type (e.g. indicator, tactic, analytic).")
    source: str = Field(..., description="Catalog origin (e.g. mitre_attack, cti_realm, digitalside).")
    normalized_value: Optional[str] = Field(default=None, description="Canonical normalized representation.")
    raw_value: Optional[str] = Field(default=None, description="Concise raw value snippet.")
    context: Optional[str] = Field(default=None, description="Concise context description.")

    # DigitalSide and multi-representation diagnostics
    source_family: Optional[str] = Field(default=None, description="Source catalog family.")
    correlation_group_id: Optional[str] = Field(default=None, description="Correlation identifier for multi-representation records.")
    representation_count: int = Field(default=1, description="Number of catalog representations of same observation.")
    multi_representation_possible: bool = Field(default=False, description="Whether this observation appears across multiple formats.")

    candidate_origin: Optional[str] = Field(default=None, description="Retrieval origin channel: FLAT, GRAPH_DISCOVERED, or DUAL.")
    final_score: Optional[float] = Field(default=None, description="Fused evidence score if available.")
    provenance_summary: Dict[str, Any] = Field(default_factory=dict, description="Safe provenance metadata.")


class ContextSecurityIndicator(BaseModel):
    """Actionable threat indicator observable for detection engineering."""
    model_config = ConfigDict(extra="forbid")

    type: str = Field(..., description="Observable type (e.g. ipv4, domain, hash, url).")
    value: str = Field(..., description="Normalized observable value.")
    raw_value: str = Field(..., description="Raw observable value extracted from ticket.")
    role: str = Field(default="INDICATOR", description="Semantic role: INDICATOR or DERIVED_INDICATOR.")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Extraction confidence.")
    network_scope: Optional[str] = Field(default=None, description="Network scope (public, private, loopback) if IP.")


class ContextSourceContext(BaseModel):
    """Reporting context observable (never treated as a malicious indicator)."""
    model_config = ConfigDict(extra="forbid")

    type: str = Field(..., description="Context type (e.g. url, domain).")
    value: str = Field(..., description="Normalized value.")
    raw_value: str = Field(..., description="Raw value.")
    role: str = Field(default="SOURCE_CONTEXT", description="Semantic role (strictly SOURCE_CONTEXT).")


class ContextAttackReference(BaseModel):
    """Taxonomic ATT&CK reference extracted verbatim from ticket."""
    model_config = ConfigDict(extra="forbid")

    attack_id: str = Field(..., description="MITRE ATT&CK technique ID.")
    raw_value: str = Field(..., description="Verbatim raw string from ticket.")


class ContextTicketSummary(BaseModel):
    """Strictly partitioned ticket summary for bounded LLM context."""
    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(..., description="Ticket identifier.")
    title: str = Field(default="", description="Sanitized headline.")
    description: str = Field(default="", description="Sanitized security narrative.")
    severity: str = Field(default="info", description="Severity level.")
    source: str = Field(..., description="Ingestion channel origin.")
    security_indicators: List[ContextSecurityIndicator] = Field(default_factory=list, description="Actionable IOCs.")
    source_context: List[ContextSourceContext] = Field(default_factory=list, description="Reporting context (safe).")
    attack_references: List[ContextAttackReference] = Field(default_factory=list, description="Taxonomy references.")


class DetectionContextBudget(BaseModel):
    """Explicit, independent resource limits for LLM context assembly."""
    model_config = ConfigDict(extra="forbid")

    max_ticket_title_chars: int = Field(default=500, ge=10, description="Max characters for ticket title.")
    max_ticket_description_chars: int = Field(default=2000, ge=10, description="Max characters for ticket description.")
    max_security_indicators: int = Field(default=50, ge=1, description="Max actionable threat indicators in context.")
    max_source_context_items: int = Field(default=20, ge=1, description="Max reporting context items in context.")
    max_attack_references: int = Field(default=20, ge=1, description="Max raw ATT&CK references in ticket summary.")
    max_grounded_attacks: int = Field(default=20, ge=1, description="Max grounded ATT&CK objects.")
    max_grounded_entities: int = Field(default=50, ge=1, description="Max grounded canonical entities.")
    max_evidence_items: int = Field(default=20, ge=1, description="Max supporting evidence items retained.")
    max_evidence_raw_chars: int = Field(default=500, ge=10, description="Max characters for raw evidence value snippet.")
    max_evidence_context_chars: int = Field(default=500, ge=10, description="Max characters for evidence context snippet.")
    max_total_observables: int = Field(default=60, ge=1, description="Max total observables retained across all partitions.")
    max_context_chars: int = Field(default=32000, ge=500, description="Max characters for final serialized generation context.")


class DetectionGenerationContext(BaseModel):
    """Bounded, whitelisted generation context supplied to LLM provider."""
    model_config = ConfigDict(extra="forbid")

    ticket: ContextTicketSummary = Field(..., description="Partitioned ticket summary.")
    grounded_attacks: List[Dict[str, Any]] = Field(default_factory=list, description="Authoritative ATT&CK groundings.")
    grounded_entities: List[Dict[str, Any]] = Field(default_factory=list, description="Grounded canonical entities.")
    evidence_bundle_summary: Dict[str, Any] = Field(default_factory=dict, description="Bundle metadata and provenance summary.")
    evidence_items: List[ContextEvidenceItem] = Field(default_factory=list, description="Ranked, deduplicated safe evidence items.")
    detection_context: Dict[str, Any] = Field(default_factory=dict, description="Structured detection grounding from bundle.")
    generation_constraints: List[str] = Field(default_factory=list, description="Explicit rules for LLM generation.")
    context_provenance: Dict[str, Any] = Field(default_factory=dict, description="Provenance tracking of context assembly.")
    context_truncation_diagnostics: Dict[str, Any] = Field(
        default_factory=dict, description="Diagnostic records of explicit context budget enforcement."
    )

