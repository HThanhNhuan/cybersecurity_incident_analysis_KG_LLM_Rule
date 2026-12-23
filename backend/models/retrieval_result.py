"""Retrieval Result Data Model.

Represents an individual evidence record retrieved from the unified evidence catalog
by one or more retrieval methods (Exact, BM25, Dense, or Hybrid RRF).

Preserves full provenance, scoring trace, and quality flags.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class RetrievalResult(BaseModel):
    """Container for a single retrieved evidence item."""

    evidence_id: str = Field(..., description="Unique deterministic evidence ID.")
    source: str = Field(..., description="Evidence source (e.g., cti_realm, digitalside, mitre_attack).")
    evidence_type: str = Field(..., description="Unified evidence type (e.g., indicator_network, source_context).")
    raw_value: str = Field(..., description="Original raw value.")
    normalized_value: str = Field(..., description="Canonical normalized representation.")
    context: str = Field(default="", description="Narrative or structural context.")
    canonical_entity_ids: List[str] = Field(default_factory=list, description="Associated canonical entity IDs.")
    retrieval_method: str = Field(..., description="Primary retrieval method: exact_match, bm25, dense, or hybrid_rrf.")
    raw_score: float = Field(default=0.0, description="Raw score from the primary retriever.")
    rank: int = Field(default=1, description="Rank in the returned result list (1-based).")
    fused_score: Optional[float] = Field(default=None, description="Fused score if hybrid fusion was applied.")
    provenance: Optional[Dict[str, Any]] = Field(default=None, description="Original source provenance details.")
    quality_flags: List[str] = Field(default_factory=list, description="Quality flags on the evidence item.")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Additional metadata and retrieval tracing.")

    def to_display_dict(self) -> Dict[str, Any]:
        """Compact representation for human-readable display or context formatting."""
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "evidence_type": self.evidence_type,
            "raw_value": self.raw_value,
            "context": self.context[:160] + "..." if len(self.context) > 160 else self.context,
            "retrieval_method": self.retrieval_method,
            "rank": self.rank,
            "score": round(self.fused_score if self.fused_score is not None else self.raw_score, 4),
        }
