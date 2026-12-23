"""Joint Candidate Reranker for Knowledge Graph v1 (Phase KG-4A).

Constructs a unified candidate pool combining flat retrieval results and
graph-expanded evidence items, applies joint relevance scoring, and ranks
candidates fairly before fixed budget truncation.

Prevents naive candidate displacement by ensuring that graph candidates
compete transparently against flat candidates.

Design Reference: docs/THESIS_IMPLEMENTATION_LOG.md (Phase KG-4A)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.graph.adaptive.graph_candidate_scorer import (
    GraphCandidateScoreResult,
    GraphCandidateScorer,
    RELATION_PRIORS,
)
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph
from backend.models.retrieval_result import RetrievalResult


@dataclass
class RerankedCandidateItem:
    """Detailed record for an individual candidate in the jointly reranked pool."""

    evidence_id: str
    source: str
    final_score: float
    original_flat_rank: Optional[int] = None
    flat_score: Optional[float] = None
    graph_discovered: bool = False
    graph_path: Optional[str] = None
    graph_hops: Optional[int] = None
    graph_relation_types: List[str] = field(default_factory=list)
    graph_relevance_score: Optional[float] = None
    selection_reason: str = "FLAT_RETRIEVAL"

    def to_dict(self) -> Dict[str, Any]:
        """Convert candidate item to dictionary for serialization."""
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "final_score": round(self.final_score, 4),
            "original_flat_rank": self.original_flat_rank,
            "flat_score": round(self.flat_score, 4) if self.flat_score is not None else None,
            "graph_discovered": self.graph_discovered,
            "graph_path": self.graph_path,
            "graph_hops": self.graph_hops,
            "graph_relation_types": self.graph_relation_types,
            "graph_relevance_score": round(self.graph_relevance_score, 4) if self.graph_relevance_score is not None else None,
            "selection_reason": self.selection_reason,
        }


@dataclass
class JointRerankResult:
    """Outcome of joint candidate reranking across flat and graph pools."""

    ranked_candidates: List[RerankedCandidateItem]
    top_k_evidence_ids: List[str]
    total_candidates_pooled: int
    graph_candidates_pooled: int
    flat_candidates_pooled: int
    graph_candidates_selected: int
    graph_candidates_rejected: int
    flat_items_displaced: List[str]
    graph_items_promoted: List[str]

    def to_dict(self) -> Dict[str, Any]:
        """Convert result summary to dictionary."""
        return {
            "top_k_evidence_ids": self.top_k_evidence_ids,
            "total_candidates_pooled": self.total_candidates_pooled,
            "graph_candidates_pooled": self.graph_candidates_pooled,
            "flat_candidates_pooled": self.flat_candidates_pooled,
            "graph_candidates_selected": self.graph_candidates_selected,
            "graph_candidates_rejected": self.graph_candidates_rejected,
            "displaced_count": len(self.flat_items_displaced),
            "flat_items_displaced": self.flat_items_displaced,
            "graph_items_promoted": self.graph_items_promoted,
            "candidates": [c.to_dict() for c in self.ranked_candidates],
        }


class JointCandidateReranker:
    """Merges, scores, and reranks flat and graph-discovered evidence candidates."""

    def __init__(
        self,
        scorer: Optional[GraphCandidateScorer] = None,
        corroboration_bonus: float = 0.05,
        exact_boost: float = 0.10,
    ) -> None:
        """Initialize reranker.

        Args:
            scorer: GraphCandidateScorer instance for scoring graph items.
            corroboration_bonus: Additive score bonus for dual flat+graph candidate items.
            exact_boost: Additive boost for exact IOC matches.
        """
        self.scorer = scorer or GraphCandidateScorer()
        self.corroboration_bonus = corroboration_bonus
        self.exact_boost = exact_boost

    def rerank(
        self,
        query_text: str,
        flat_results: List[RetrievalResult],
        discovered_evidence_ids: List[str],
        path_explanations: List[str],
        seed_evidence_ids: List[str],
        runtime_graph: RuntimeKnowledgeGraph,
        evidence_budget: int = 10,
    ) -> JointRerankResult:
        """Execute unified scoring and reranking on merged candidate pool."""
        # 1. Map path explanations to evidence IDs
        ev_path_map: Dict[str, str] = {}
        for path in path_explanations:
            for eid in discovered_evidence_ids:
                if eid in path:
                    ev_path_map[eid] = path

        # Seed rank mapping
        seed_rank_map: Dict[str, int] = {}
        for rank_idx, r in enumerate(flat_results, 1):
            seed_rank_map[r.evidence_id] = rank_idx

        # 2. Build unified candidate pool
        pool: Dict[str, Dict[str, Any]] = {}

        # Ingest flat candidates
        flat_top_ids = [r.evidence_id for r in flat_results[:evidence_budget]]
        for rank_idx, r in enumerate(flat_results, 1):
            eid = r.evidence_id
            flat_norm = 1.0 / (1.0 + 0.10 * max(0, rank_idx - 1))
            if r.retrieval_method == "exact_match" or (r.fused_score or 0.0) >= 1.0:
                flat_norm += self.exact_boost

            pool[eid] = {
                "evidence_id": eid,
                "source": r.source,
                "original_flat_rank": rank_idx,
                "flat_score": r.fused_score if r.fused_score is not None else r.raw_score,
                "flat_norm": flat_norm,
                "graph_discovered": False,
                "graph_path": None,
                "graph_hops": None,
                "graph_relation_types": [],
                "graph_relevance_score": None,
                "final_score": flat_norm,
                "selection_reason": "FLAT_RETRIEVAL",
            }

        # Ingest graph candidates
        for eid in discovered_evidence_ids:
            path = ev_path_map.get(eid, "")
            arrows = path.count("->") + path.count("<-") if path else 4
            hops = max(1, arrows // 2)
            rels = [rel for rel in RELATION_PRIORS if rel in path]

            # Find originating seed rank
            seed_rank = 3
            origin_seed = None
            for sid in seed_evidence_ids:
                if sid in path:
                    origin_seed = sid
                    seed_rank = seed_rank_map.get(sid, 3)
                    break

            ev_node = runtime_graph.evidence_by_id.get(eid)
            source_name = ev_node.source if ev_node is not None else "graph_expanded"

            score_res: GraphCandidateScoreResult = self.scorer.score_candidate(
                evidence_id=eid,
                query_text=query_text,
                evidence_node=ev_node,
                originating_seed_rank=seed_rank,
                path_explanation=path,
                originating_seed_id=origin_seed,
            )
            g_score = score_res.final_graph_score

            if eid in pool:
                # Dual candidate: found in flat AND corroborated by graph
                pool[eid]["graph_discovered"] = True
                pool[eid]["graph_path"] = path
                pool[eid]["graph_hops"] = hops
                pool[eid]["graph_relation_types"] = rels
                pool[eid]["graph_relevance_score"] = g_score
                flat_norm = pool[eid]["flat_norm"]
                pool[eid]["final_score"] = (
                    max(flat_norm, g_score)
                    + self.corroboration_bonus * min(flat_norm, g_score)
                )
                pool[eid]["selection_reason"] = "CORROBORATED_FLAT_AND_GRAPH"
            else:
                # Graph-only candidate
                pool[eid] = {
                    "evidence_id": eid,
                    "source": source_name,
                    "original_flat_rank": None,
                    "flat_score": None,
                    "flat_norm": 0.0,
                    "graph_discovered": True,
                    "graph_path": path,
                    "graph_hops": hops,
                    "graph_relation_types": rels,
                    "graph_relevance_score": g_score,
                    "final_score": g_score,
                    "selection_reason": "GRAPH_DISCOVERED",
                }

        # 3. Deterministic Sorting:
        # Sort by: final_score DESC, original_flat_rank ASC (None -> 999), evidence_id ASC
        def sort_key(item: Dict[str, Any]) -> Tuple[float, int, str]:
            f_score = item["final_score"]
            f_rank = item["original_flat_rank"] if item["original_flat_rank"] is not None else 999
            return (-f_score, f_rank, item["evidence_id"])

        sorted_items = sorted(pool.values(), key=sort_key)

        # 4. Truncation to Budget
        top_slice = sorted_items[:evidence_budget]
        final_candidates: List[RerankedCandidateItem] = [
            RerankedCandidateItem(
                evidence_id=it["evidence_id"],
                source=it["source"],
                final_score=it["final_score"],
                original_flat_rank=it["original_flat_rank"],
                flat_score=it["flat_score"],
                graph_discovered=it["graph_discovered"],
                graph_path=it["graph_path"],
                graph_hops=it["graph_hops"],
                graph_relation_types=it["graph_relation_types"],
                graph_relevance_score=it["graph_relevance_score"],
                selection_reason=it["selection_reason"],
            )
            for it in top_slice
        ]

        final_ids = [c.evidence_id for c in final_candidates]

        # 5. Displacement Statistics
        flat_displaced = [fid for fid in flat_top_ids if fid not in final_ids]
        graph_promoted = [
            cid for cid in final_ids
            if pool[cid]["graph_discovered"] and cid not in flat_top_ids
        ]

        graph_selected_count = sum(1 for c in final_candidates if c.graph_discovered)
        graph_rejected_count = sum(
            1 for it in sorted_items[evidence_budget:] if it["graph_discovered"]
        )

        return JointRerankResult(
            ranked_candidates=final_candidates,
            top_k_evidence_ids=final_ids,
            total_candidates_pooled=len(pool),
            graph_candidates_pooled=len(discovered_evidence_ids),
            flat_candidates_pooled=len(flat_results),
            graph_candidates_selected=graph_selected_count,
            graph_candidates_rejected=graph_rejected_count,
            flat_items_displaced=flat_displaced,
            graph_items_promoted=graph_promoted,
        )
