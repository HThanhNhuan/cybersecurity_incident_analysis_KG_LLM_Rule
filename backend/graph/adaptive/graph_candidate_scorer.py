"""Graph Candidate Scorer for Knowledge Graph v1 (Phase KG-4A).

Computes transparent, explainable relevance scores for graph-discovered evidence candidates.
Prevents unconstrained candidate displacement by ensuring graph items earn budget slots
based on query relevance, originating seed authority, path quality, and relation priors.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase KG-4A)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from backend.graph.graph_schema import EvidenceNode, RelationType


# Pre-declared, frozen relation relevance priors for Tier-1 relations
RELATION_PRIORS: Dict[str, float] = {
    RelationType.DETECTS.value: 1.00,        # Direct detection strategy link
    RelationType.HAS_ANALYTIC.value: 0.95,   # Concrete CAR/Sigma rule link
    RelationType.SUBTECHNIQUE_OF.value: 0.85, # Hierarchical technique taxonomy
    RelationType.BELONGS_TO.value: 0.75,     # Tactic classification link
    RelationType.EVIDENCE_REFERS_TO.value: 0.70, # Grounded evidence-to-entity reference
    RelationType.USES.value: 0.50,           # Broad behavioral fan-out link
}


@dataclass
class GraphCandidateScoreResult:
    """Detailed scoring breakdown for a graph-discovered evidence candidate."""

    evidence_id: str
    query_similarity: float
    seed_relevance: float
    relation_prior: float
    hop_count: int
    hop_penalty: float
    raw_graph_relevance: float
    final_graph_score: float
    originating_seed_id: Optional[str] = None
    traversed_path: Optional[str] = None
    scoring_trace: Dict[str, Any] = field(default_factory=dict)


class GraphCandidateScorer:
    """Computes relevance scores for graph-expanded evidence items."""

    def __init__(
        self,
        w_query: float = 0.40,
        w_seed: float = 0.35,
        w_relation: float = 0.25,
        hop_penalty_rate: float = 0.15,
        relation_priors: Optional[Dict[str, float]] = None,
    ) -> None:
        """Initialize candidate scorer with frozen pre-declared weights.

        Weights:
        - w_query: Weight for lexical term overlap between query and evidence text.
        - w_seed: Weight for originating retrieval seed authority (rank discount).
        - w_relation: Weight for relation prior along the traversal path.
        - hop_penalty_rate: Penalty deducted for each hop beyond 1.
        """
        self.w_query = w_query
        self.w_seed = w_seed
        self.w_relation = w_relation
        self.hop_penalty_rate = hop_penalty_rate
        self.relation_priors = relation_priors or dict(RELATION_PRIORS)

    @staticmethod
    def _tokenize(text: str) -> Set[str]:
        """Extract alphanumeric token set from text."""
        return set(re.findall(r"[a-zA-Z0-9_\.\-]+", text.lower()))

    def compute_query_similarity(self, query_tokens: Set[str], evidence_text: str) -> float:
        """Compute normalized lexical term overlap against evidence text."""
        if not query_tokens or not evidence_text:
            return 0.0
        ev_tokens = self._tokenize(evidence_text)
        if not ev_tokens:
            return 0.0
        overlap = len(query_tokens & ev_tokens)
        return min(1.0, overlap / float(min(len(query_tokens), 10)))

    def score_candidate(
        self,
        evidence_id: str,
        query_text: str,
        evidence_node: Optional[EvidenceNode] = None,
        originating_seed_rank: int = 1,
        path_explanation: str = "",
        originating_seed_id: Optional[str] = None,
    ) -> GraphCandidateScoreResult:
        """Compute bounded relevance score for a single graph-discovered evidence item."""
        q_tokens = self._tokenize(query_text)

        # 1. Query Relevance
        ev_text = ""
        if evidence_node is not None:
            raw_str = str(evidence_node.raw_value or "")
            norm_str = str(evidence_node.normalized_value or "")
            ctx_str = str(evidence_node.context or "")
            ev_text = f"{raw_str} {norm_str} {ctx_str}"
        query_sim = self.compute_query_similarity(q_tokens, ev_text)

        # 2. Seed Relevance (Rank Discount)
        seed_rel = 1.0 / (1.0 + 0.15 * max(0, originating_seed_rank - 1))

        # 3. Path & Relation Quality
        hops = 1
        if path_explanation:
            arrows = path_explanation.count("->") + path_explanation.count("<-")
            hops = max(1, arrows // 2)

        priors_found: List[float] = []
        for rel_name, pval in self.relation_priors.items():
            if rel_name in path_explanation:
                priors_found.append(pval)
        rel_prior = min(priors_found) if priors_found else 0.70

        # 4. Hop Penalty
        hop_penalty = self.hop_penalty_rate * max(0, hops - 1)

        # 5. Combined Graph Relevance
        raw_score = (
            self.w_query * query_sim
            + self.w_seed * seed_rel
            + self.w_relation * rel_prior
            - hop_penalty
        )
        final_score = max(0.0, min(1.0, raw_score))

        trace = {
            "w_query": self.w_query,
            "w_seed": self.w_seed,
            "w_relation": self.w_relation,
            "hop_penalty_rate": self.hop_penalty_rate,
            "originating_seed_rank": originating_seed_rank,
            "hops": hops,
        }

        return GraphCandidateScoreResult(
            evidence_id=evidence_id,
            query_similarity=round(query_sim, 4),
            seed_relevance=round(seed_rel, 4),
            relation_prior=round(rel_prior, 4),
            hop_count=hops,
            hop_penalty=round(hop_penalty, 4),
            raw_graph_relevance=round(raw_score, 4),
            final_graph_score=round(final_score, 4),
            originating_seed_id=originating_seed_id,
            traversed_path=path_explanation,
            scoring_trace=trace,
        )
