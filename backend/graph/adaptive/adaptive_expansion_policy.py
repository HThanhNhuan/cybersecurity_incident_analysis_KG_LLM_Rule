"""Adaptive Expansion Policy for Knowledge Graph v1 (Phase KG-4A).

Determines whether bounded Knowledge Graph expansion should be triggered
based exclusively on runtime-safe inference signals.

Enforces:
- Zero benchmark-label or evaluation-metadata leakage.
- Explainable trigger decisions with explicit reasons and feature logs.
- Conservative defaults to avoid indiscriminate candidate displacement.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase KG-4A)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph
from backend.models.retrieval_result import RetrievalResult


@dataclass
class AdaptiveTriggerDecision:
    """Explainable outcome of an adaptive expansion trigger evaluation."""

    is_triggered: bool
    trigger_reasons: List[str] = field(default_factory=list)
    trigger_features: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert decision to serialization-friendly dictionary."""
        return {
            "is_triggered": self.is_triggered,
            "trigger_reasons": self.trigger_reasons,
            "trigger_features": self.trigger_features,
        }


class AdaptiveExpansionPolicy:
    """Policy evaluating whether post-retrieval graph expansion is warranted."""

    def __init__(
        self,
        exact_margin_threshold: float = 0.50,
        composite_token_threshold: int = 5,
        min_connected_seeds: int = 1,
    ) -> None:
        """Initialize adaptive policy with frozen conservative thresholds.

        Args:
            exact_margin_threshold: Score gap threshold between rank-1 and rank-3
                above which an exact IoC match is deemed dominant.
            composite_token_threshold: Minimum token count to classify query as composite/narrative.
            min_connected_seeds: Minimum number of seeds with active graph relations required to trigger.
        """
        self.exact_margin_threshold = exact_margin_threshold
        self.composite_token_threshold = composite_token_threshold
        self.min_connected_seeds = min_connected_seeds

    @staticmethod
    def _tokenize(text: str) -> Set[str]:
        """Extract alphanumeric token set from text."""
        return set(re.findall(r"[a-zA-Z0-9_\.\-]+", text.lower()))

    def evaluate_trigger(
        self,
        query_text: str,
        observables: Optional[List[Tuple[str, str]]] = None,
        flat_results: Optional[List[RetrievalResult]] = None,
        seed_evidence_ids: Optional[List[str]] = None,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
    ) -> AdaptiveTriggerDecision:
        """Evaluate whether graph expansion should trigger for this query.

        CRITICAL SAFEGUARD:
        This method receives strictly runtime-safe inputs.
        Passing ground-truth targets or evaluation metadata is prohibited.
        """
        obs_list = observables or []
        results = flat_results or []
        seeds = seed_evidence_ids or [r.evidence_id for r in results[:3]]

        # 1. Feature Extraction
        obs_count = len(obs_list)
        q_tokens = self._tokenize(query_text)
        token_count = len(q_tokens)

        # Flat retrieval score landscape
        top1_score = results[0].fused_score if results else 0.0
        if top1_score is None:
            top1_score = results[0].raw_score if results else 0.0

        rank3_score = results[2].fused_score if len(results) >= 3 else 0.0
        if rank3_score is None and len(results) >= 3:
            rank3_score = results[2].raw_score

        top_k_margin = (top1_score or 0.0) - (rank3_score or 0.0)

        # Exact match presence
        has_exact = any(
            r.retrieval_method == "exact_match" or (r.fused_score or 0.0) >= 1.0
            for r in results[:3]
        )

        # Graph connectivity of retrieval seeds
        connected_seed_count = 0
        if runtime_graph is not None:
            for sid in seeds:
                node_id = f"evidence:{sid}"
                out_edges = len(runtime_graph.outgoing.get(node_id, []))
                in_edges = len(runtime_graph.incoming.get(node_id, []))
                if out_edges > 0 or in_edges > 0:
                    connected_seed_count += 1

        features: Dict[str, Any] = {
            "query_token_count": token_count,
            "observable_count": obs_count,
            "has_exact_match": has_exact,
            "top1_score": round(float(top1_score or 0.0), 4),
            "top_k_score_margin": round(float(top_k_margin), 4),
            "seed_count": len(seeds),
            "seed_graph_connected_count": connected_seed_count,
        }

        # 2. Rule Evaluation
        reasons: List[str] = []

        # Rule 1: No graph connectivity among seeds -> Traversal cannot discover nodes
        if connected_seed_count < self.min_connected_seeds:
            reasons.append("SEEDS_NOT_GRAPH_CONNECTED")
            return AdaptiveTriggerDecision(
                is_triggered=False,
                trigger_reasons=reasons,
                trigger_features=features,
            )

        # Rule 2: Strong exact IOC match dominance -> Flat retrieval is definitive
        if obs_count > 0 and has_exact:
            reasons.append("STRONG_EXACT_IOC_MATCH")
            return AdaptiveTriggerDecision(
                is_triggered=False,
                trigger_reasons=reasons,
                trigger_features=features,
            )

        # Rule 3: Narrative / Composite / Technique Intent with active seeds -> Trigger
        if token_count >= self.composite_token_threshold or obs_count == 0:
            reasons.append("COMPOSITE_RELATIONAL_INTENT")
            return AdaptiveTriggerDecision(
                is_triggered=True,
                trigger_reasons=reasons,
                trigger_features=features,
            )

        # Default fallback: If seeds are connected, allow graph exploration
        reasons.append("DEFAULT_GRAPH_EXPLORATION")
        return AdaptiveTriggerDecision(
            is_triggered=True,
            trigger_reasons=reasons,
            trigger_features=features,
        )

