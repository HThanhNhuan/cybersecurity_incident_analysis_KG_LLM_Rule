"""Context Bundle Data Model.

Packages retrieved evidence, canonical entities, ATT&CK mappings,
and formatted prompt context for a SecurityTicket while preserving
full provenance and retrieval traceability.
"""

from __future__ import annotations

from typing import Any, Dict, List
from pydantic import BaseModel, Field

from backend.models.retrieval_result import RetrievalResult


class ContextBundle(BaseModel):
    """Encapsulates the complete context retrieved and synthesized for a ticket."""

    ticket_id: str = Field(..., description="ID of the SecurityTicket for which context was built.")
    query_text: str = Field(..., description="Synthesized search query text built from ticket fields.")
    extracted_query_entities: List[Dict[str, Any]] = Field(
        default_factory=list, description="Structured indicators and entities extracted from ticket."
    )
    retrieved_evidence: List[RetrievalResult] = Field(
        default_factory=list, description="Ranked list of retrieved evidence records."
    )
    canonical_entities: List[Dict[str, Any]] = Field(
        default_factory=list, description="Canonical threat entities associated with retrieved evidence."
    )
    attack_mappings: List[Dict[str, Any]] = Field(
        default_factory=list, description="MITRE ATT&CK techniques associated with query or retrieved evidence."
    )
    retrieval_trace: Dict[str, Any] = Field(
        default_factory=dict, description="Detailed trace of retrieval execution, methods, and fusion scores."
    )
    source_distribution: Dict[str, int] = Field(
        default_factory=dict, description="Counts of retrieved evidence records per source."
    )
    context_text: str = Field(
        default="", description="Compact, human- and LLM-readable formatted context representation."
    )

    @property
    def formatted_context_text(self) -> str:
        """Alias for context_text."""
        return self.context_text

    @property
    def context_length_chars(self) -> int:
        """Length of context_text in characters."""
        return len(self.context_text)

    def summary(self) -> Dict[str, Any]:
        """Compact summary of bundle contents."""
        return {
            "ticket_id": self.ticket_id,
            "retrieved_count": len(self.retrieved_evidence),
            "sources": self.source_distribution,
            "attack_techniques": [m.get("technique_id") for m in self.attack_mappings if m.get("technique_id")],
            "context_length_chars": len(self.context_text),
        }
