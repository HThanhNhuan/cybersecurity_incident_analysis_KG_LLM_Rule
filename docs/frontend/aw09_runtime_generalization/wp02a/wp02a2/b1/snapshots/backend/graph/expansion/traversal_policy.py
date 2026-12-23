"""Traversal Policy for Graph Expansion (Phase KG-3).

Defines traversal rules, direction policies, budget limits, confidence tier filters,
and scenario quarantine boundaries for post-retrieval context expansion.

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

from typing import Optional, Set
from pydantic import BaseModel, Field

from backend.graph.graph_schema import (
    EdgeConfidenceTier,
    GraphScope,
    RelationType,
)


class TraversalPolicy(BaseModel):
    """Configuration governing graph expansion traversal behavior."""

    max_hops: int = Field(default=2, ge=1, le=10, description="Maximum traversal depth from seed nodes")
    max_expanded_nodes: int = Field(default=50, ge=1, description="Global node budget limit")
    max_expanded_edges: int = Field(default=100, ge=1, description="Global edge budget limit")

    allowed_confidence_tiers: Set[EdgeConfidenceTier] = Field(
        default_factory=lambda: {EdgeConfidenceTier.DETERMINISTIC},
        description="Allowed confidence tiers (defaults strictly to Tier 1 DETERMINISTIC)",
    )

    allowed_scopes: Set[GraphScope] = Field(
        default_factory=lambda: {GraphScope.OPERATIONAL, GraphScope.REFERENCE},
        description="Allowed graph scopes. EVALUATION_ONLY is strictly prohibited",
    )

    allowed_relations: Optional[Set[RelationType]] = Field(
        default=None,
        description="Restricted subset of relations to traverse. None allows all valid operational relations",
    )

    # Controlled traversal direction rules
    allow_forward: bool = Field(default=True, description="Allow standard forward edge traversal")
    allow_reverse_detects: bool = Field(
        default=True,
        description="Allow reverse DETECTS traversal (Technique <- DETECTS - Strategy)",
    )
    allow_reverse_subtechnique: bool = Field(
        default=True,
        description="Allow reverse SUBTECHNIQUE_OF traversal (Parent <- SUBTECHNIQUE_OF - Child)",
    )
    allow_reverse_evidence_refers_to: bool = Field(
        default=True,
        description="Allow reverse EVIDENCE_REFERS_TO traversal (Entity <- EVIDENCE_REFERS_TO - Evidence)",
    )
    allow_reverse_uses: bool = Field(
        default=False,
        description="Allow reverse USES traversal (Technique <- USES - Actor). Strictly False by default",
    )

    reverse_evidence_budget: int = Field(
        default=20,
        ge=0,
        description="Maximum number of evidence nodes recoverable via reverse EVIDENCE_REFERS_TO",
    )

    # Scenario boundary isolation
    origin_scenario_id: Optional[str] = Field(
        default=None,
        description="Originating benchmark scenario ID. If set, traversal into another scenario is strictly prohibited",
    )
    quarantine_benchmark_scenarios_without_origin: bool = Field(
        default=True,
        description="Fail closed by blocking BENCHMARK_SCENARIO nodes when origin_scenario_id is None",
    )

    def is_relation_allowed(self, relation: RelationType) -> bool:
        """Check if relation predicate is permitted under policy."""
        if self.allowed_relations is None:
            return True
        return relation in self.allowed_relations

    def is_tier_allowed(self, tier: EdgeConfidenceTier) -> bool:
        """Check if confidence tier is permitted under policy."""
        return tier in self.allowed_confidence_tiers

    def is_scope_allowed(self, scope: GraphScope) -> bool:
        """Check if edge scope is permitted under policy."""
        if scope == GraphScope.EVALUATION_ONLY:
            return False
        return scope in self.allowed_scopes
