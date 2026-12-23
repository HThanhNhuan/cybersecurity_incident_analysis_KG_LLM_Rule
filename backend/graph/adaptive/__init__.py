"""Adaptive Graph Expansion and Joint Candidate Reranking (Phase KG-4A).

Exports:
- AdaptiveExpansionPolicy: Decides whether graph expansion is warranted based on runtime signals.
- AdaptiveTriggerDecision: Explainable record of the adaptive trigger evaluation.
- GraphCandidateScorer: Evaluates path- and query-aware relevance of graph-expanded candidates.
- GraphCandidateScoreResult: Breakdown of scores for graph-expanded candidates.
- JointCandidateReranker: Performs joint candidate pooling, scoring, and displacement-safe reranking.
- JointRerankResult: Summary of joint candidate reranking outcome.
- RerankedCandidateItem: Individual scored item in the final candidate pool.
"""

from backend.graph.adaptive.adaptive_expansion_policy import (
    AdaptiveExpansionPolicy,
    AdaptiveTriggerDecision,
)
from backend.graph.adaptive.graph_candidate_scorer import (
    GraphCandidateScoreResult,
    GraphCandidateScorer,
    RELATION_PRIORS,
)
from backend.graph.adaptive.joint_candidate_reranker import (
    JointCandidateReranker,
    JointRerankResult,
    RerankedCandidateItem,
)

__all__ = [
    "AdaptiveExpansionPolicy",
    "AdaptiveTriggerDecision",
    "GraphCandidateScoreResult",
    "GraphCandidateScorer",
    "RELATION_PRIORS",
    "JointCandidateReranker",
    "JointRerankResult",
    "RerankedCandidateItem",
]

