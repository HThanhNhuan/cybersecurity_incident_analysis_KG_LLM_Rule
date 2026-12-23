"""Candidate Entity Relation Model for Entity-to-Entity Similarities.

Represents similarity or variant relationship between TWO distinct CanonicalEntities
(e.g., Industroyer vs Industroyer2, Scattered Spider vs Wizard Spider).
Candidate relationships are flagged for review and are NOT auto-merged.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class CandidateEntityRelation(BaseModel):
    """Pairwise relationship connecting two distinct CanonicalEntities for expert review."""

    relation_id: str = Field(description="Deterministic UUIDv5 identifier for this candidate relationship")
    entity_a_id: str = Field(description="Canonical entity ID of the first entity")
    entity_b_id: str = Field(description="Canonical entity ID of the second entity")
    entity_type: str = Field(description="Strict ontology entity type of both entities")
    basis: str = Field(description="Specific rule or pattern description that triggered the candidate match")
    basis_category: str = Field(
        default="multiword_token_overlap",
        description="Standardized basis category: version_variant_overlap, shred_family_pattern, wiper_pattern, multiword_token_overlap",
    )
    candidate_score: Optional[float] = Field(
        default=None,
        description="Optional numerical similarity or heuristic confidence score",
    )
    source_sets: Dict[str, List[str]] = Field(
        description="Source dataset provenance sets for entity_a and entity_b",
    )
    auto_merged: bool = Field(
        default=False,
        description="Whether this candidate relation was auto-merged (always False in v1.1 hardening)",
    )
    manual_review: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Placeholder for expert human review decision (must remain null until reviewed)",
    )

    model_config = ConfigDict(extra="forbid")
