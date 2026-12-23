"""Hybrid Retrieval Service with Reciprocal Rank Fusion (RRF) and Query-Aware Weighted Fusion.

Combines:
1. Exact entity & IOC retrieval (deterministic type-safe exact match)
2. MITRE ATT&CK technique & tactic retrieval
3. BM25 lexical retrieval
4. Dense semantic retrieval (all-MiniLM-L6-v2)

Fusion & Ranking:
- Reciprocal Rank Fusion (RRF) for lexical (BM25) and semantic (Dense) ranks:
  RRF(d) = sum(w_i / (k + rank_i(d))) with default k = 60.
- Query-Aware Routing:
  Dynamic structural classification (QueryRouterService) assigns adaptive weights:
  * IOC_HEAVY: w_bm25=1.0, w_dense=0.05
  * ATTACK_ENTITY: w_bm25=1.0, w_dense=0.10
  * NARRATIVE_SEMANTIC: w_bm25=0.5, w_dense=0.50
  * MIXED: w_bm25=0.9, w_dense=0.15
- Authoritative exact match prioritization (+1.0 exact boost) guarantees that
  deterministic matches are never suppressed by statistical/semantic similarity.
- Strict deduplication by evidence_id.
- Complete retrieval tracing (sources, individual scores, ranks, fusion weights).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.evidence import UnifiedEvidenceRecord
from backend.models.retrieval_result import RetrievalResult
from backend.services.bm25_retriever import BM25Retriever
from backend.services.dense_retriever import DenseRetriever
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.query_router_service import QueryRouterService, QueryRoutingDecision


class HybridRetrievalService:
    """Orchestrates exact, lexical, and dense retrieval with RRF and query-aware weighted fusion."""

    DEFAULT_RRF_K = 60
    EXACT_MATCH_BOOST = 1.0

    def __init__(
        self,
        exact_retriever: ExactMatchRetriever,
        bm25_retriever: BM25Retriever,
        dense_retriever: DenseRetriever,
        default_rrf_k: int = DEFAULT_RRF_K,
        exact_match_boost: float = EXACT_MATCH_BOOST,
    ):
        self.exact_retriever = exact_retriever
        self.bm25_retriever = bm25_retriever
        self.dense_retriever = dense_retriever
        self.default_rrf_k = default_rrf_k
        self.exact_match_boost = exact_match_boost

    def retrieve(
        self,
        query_text: str,
        iocs: Optional[List[Tuple[str, str]]] = None,
        attack_ids: Optional[List[str]] = None,
        canonical_ids: Optional[List[str]] = None,
        named_entities: Optional[List[Tuple[str, str]]] = None,
        top_k: int = 50,
        rrf_k: Optional[int] = None,
        mode: str = "hybrid_rrf",
        w_bm25: Optional[float] = None,
        w_dense: Optional[float] = None,
    ) -> Tuple[List[RetrievalResult], Dict[str, Any]]:
        """Execute retrieval across configured retrievers and fuse results.

        Supported modes:
        - "hybrid_rrf": Equal weights (1.0 / (k + rank)) for BM25 and Dense
        - "query_aware_weighted": Dynamic structural classification via QueryRouterService
        - "weighted_rrf": Configurable explicit weights w_bm25 and w_dense
        - "exact_bm25": Exact match + BM25 only
        - "exact_dense": Exact match + Dense only
        - "bm25": BM25 lexical only
        - "dense": Dense semantic only
        - "exact_only": Exact match only

        Returns:
            Tuple of (ranked_results, global_retrieval_trace)
        """
        k_val = rrf_k if rrf_k is not None else self.default_rrf_k

        # Determine effective fusion weights
        routing_decision: Optional[QueryRoutingDecision] = None
        if mode == "query_aware_weighted":
            routing_decision = QueryRouterService.route_query(
                query_text=query_text,
                iocs=iocs,
                attack_ids=attack_ids,
                canonical_ids=canonical_ids,
                named_entities=named_entities,
            )
            effective_w_bm25 = w_bm25 if w_bm25 is not None else routing_decision.w_bm25
            effective_w_dense = w_dense if w_dense is not None else routing_decision.w_dense
            effective_exact_boost = routing_decision.exact_boost * self.exact_match_boost
        elif mode == "weighted_rrf":
            effective_w_bm25 = w_bm25 if w_bm25 is not None else 1.0
            effective_w_dense = w_dense if w_dense is not None else 1.0
            effective_exact_boost = self.exact_match_boost
        else:
            effective_w_bm25 = 1.0
            effective_w_dense = 1.0
            effective_exact_boost = self.exact_match_boost

        # 1. Execute individual retrievers according to mode
        exact_results: List[RetrievalResult] = []
        if mode in ("hybrid_rrf", "query_aware_weighted", "weighted_rrf", "exact_bm25", "exact_dense", "exact_only"):
            exact_results = self.exact_retriever.retrieve(
                iocs=iocs,
                attack_ids=attack_ids,
                canonical_ids=canonical_ids,
                named_entities=named_entities,
                top_k=top_k * 2,
            )

        bm25_results: List[RetrievalResult] = []
        if mode in ("hybrid_rrf", "query_aware_weighted", "weighted_rrf", "bm25", "exact_bm25") and query_text.strip():
            bm25_results = self.bm25_retriever.retrieve(query_text=query_text, top_k=top_k * 2)

        dense_results: List[RetrievalResult] = []
        if mode in ("hybrid_rrf", "query_aware_weighted", "weighted_rrf", "dense", "exact_dense") and query_text.strip():
            dense_results = self.dense_retriever.retrieve(query_text=query_text, top_k=top_k * 2)

        # 2. Collect per-evidence scores and ranks
        candidate_records: Dict[str, RetrievalResult] = {}
        retriever_ranks: Dict[str, Dict[str, int]] = {}
        retriever_scores: Dict[str, Dict[str, float]] = {}

        for res in exact_results:
            eid = res.evidence_id
            candidate_records[eid] = res
            retriever_ranks.setdefault(eid, {})["exact_match"] = res.rank
            retriever_scores.setdefault(eid, {})["exact_match"] = res.raw_score

        for res in bm25_results:
            eid = res.evidence_id
            if eid not in candidate_records:
                candidate_records[eid] = res
            retriever_ranks.setdefault(eid, {})["bm25"] = res.rank
            retriever_scores.setdefault(eid, {})["bm25"] = res.raw_score

        for res in dense_results:
            eid = res.evidence_id
            if eid not in candidate_records:
                candidate_records[eid] = res
            retriever_ranks.setdefault(eid, {})["dense"] = res.rank
            retriever_scores.setdefault(eid, {})["dense"] = res.raw_score

        # 3. Compute Fused Scores
        fused_items: List[Tuple[str, float, Dict[str, Any]]] = []

        for eid, base_res in candidate_records.items():
            ranks = retriever_ranks[eid]
            scores = retriever_scores[eid]
            retrievers = list(ranks.keys())

            # Base/Weighted RRF calculation
            rrf_score = 0.0
            if "bm25" in ranks and mode in ("hybrid_rrf", "query_aware_weighted", "weighted_rrf", "bm25", "exact_bm25"):
                rrf_score += effective_w_bm25 / (k_val + ranks["bm25"])
            if "dense" in ranks and mode in ("hybrid_rrf", "query_aware_weighted", "weighted_rrf", "dense", "exact_dense"):
                rrf_score += effective_w_dense / (k_val + ranks["dense"])

            # Exact match prioritization
            is_exact = "exact_match" in ranks
            boost = effective_exact_boost if is_exact else 0.0
            total_fused = rrf_score + boost

            trace = {
                "retrievers": retrievers,
                "ranks": ranks,
                "scores": scores,
                "rrf_score": round(rrf_score, 6),
                "w_bm25": effective_w_bm25,
                "w_dense": effective_w_dense,
                "exact_boost": boost,
                "fused_score": round(total_fused, 6),
            }
            fused_items.append((eid, total_fused, trace))

        # 4. Sort by fused score descending (with rank tie-breaking)
        fused_items.sort(key=lambda item: item[1], reverse=True)
        top_fused = fused_items[:top_k]

        final_results: List[RetrievalResult] = []
        for final_rank, (eid, score, trace) in enumerate(top_fused, start=1):
            original = candidate_records[eid]

            # Determine dominant retrieval method
            retrievers = trace["retrievers"]
            if len(retrievers) > 1:
                method = mode
            elif "exact_match" in retrievers:
                method = "exact_match"
            elif "bm25" in retrievers:
                method = "bm25"
            else:
                method = "dense"

            fused_res = RetrievalResult(
                evidence_id=original.evidence_id,
                source=original.source,
                evidence_type=original.evidence_type,
                raw_value=original.raw_value,
                normalized_value=original.normalized_value,
                context=original.context,
                canonical_entity_ids=original.canonical_entity_ids,
                retrieval_method=method,
                raw_score=original.raw_score,
                rank=final_rank,
                fused_score=round(score, 6),
                provenance=original.provenance,
                quality_flags=original.quality_flags,
                metadata={
                    **original.metadata,
                    "retrieval_trace": trace,
                },
            )
            final_results.append(fused_res)

        global_trace = {
            "mode": mode,
            "query_text": query_text,
            "rrf_k": k_val,
            "exact_boost": effective_exact_boost,
            "w_bm25": effective_w_bm25,
            "w_dense": effective_w_dense,
            "routing_decision": routing_decision.to_dict() if routing_decision else None,
            "counts": {
                "exact_returned": len(exact_results),
                "bm25_returned": len(bm25_results),
                "dense_returned": len(dense_results),
                "total_unique_candidates": len(candidate_records),
                "final_ranked_returned": len(final_results),
            },
        }

        return final_results, global_trace
