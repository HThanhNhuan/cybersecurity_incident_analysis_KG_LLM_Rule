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

_ALLOWED_RUNTIME_ROLES: Set[str] = {
    "source_claim",
    "reference_knowledge",
    "observation",
    "derived",
}
_PROHIBITED_ROLE_MARKERS: Tuple[str, ...] = (
    "benchmark_ground_truth",
    "ground_truth",
    "evaluation_only",
)
_PROHIBITED_FLAG_MARKERS: Tuple[str, ...] = (
    "benchmark_ground_truth",
    "evaluation_only",
)


def is_prohibited_runtime_evidence(
    record: Any,
    *,
    strict_role_and_provenance: bool = True,
) -> bool:
    """Return True if an evidence record/node is prohibited from runtime retrieval or KG use.

    Inspects authoritative evidence_role, quality_flags, source_object_type, graph_scope,
    and provenance validity—never relying on naive collection-name substring matches.
    """
    if record is None:
        return True

    def _get(obj: Any, attr: str, default: Any = None) -> Any:
        if isinstance(obj, dict):
            return obj.get(attr, default)
        return getattr(obj, attr, default)

    raw_role = _get(record, "evidence_role", None)
    role_val = (raw_role.value if hasattr(raw_role, "value") else raw_role)
    role_norm = str(role_val).strip().lower() if role_val is not None else ""

    if any(m in role_norm for m in _PROHIBITED_ROLE_MARKERS):
        return True

    if strict_role_and_provenance:
        if not role_norm or role_norm not in _ALLOWED_RUNTIME_ROLES:
            return True

    flags = _get(record, "quality_flags", None) or []
    if not isinstance(flags, (list, tuple, set)):
        return True
    for fl in flags:
        fl_low = str(fl).strip().lower()
        if any(m in fl_low for m in _PROHIBITED_FLAG_MARKERS):
            return True

    meta = _get(record, "metadata", None)
    if isinstance(meta, dict):
        scope_val = str(meta.get("graph_scope") or "").strip().upper()
        if scope_val == "EVALUATION_ONLY":
            return True
        if meta.get("is_ground_truth") is True or meta.get("evaluation_only") is True:
            return True

    prov = _get(record, "provenance", None)
    if prov is not None:
        if hasattr(prov, "model_dump"):
            prov_dict = prov.model_dump()
        elif isinstance(prov, dict):
            prov_dict = prov
        else:
            # Malformed non-dict provenance fails closed
            return True

        sot = str(prov_dict.get("source_object_type") or "").strip().lower()
        sfile = str(prov_dict.get("source_file") or "").strip().lower()
        spath = str(prov_dict.get("source_path") or "").strip().lower()
        if any(m in sot for m in ("benchmark_ground_truth", "evaluation_label", "scenario_answer")):
            return True
        if any(m in sfile for m in ("dataset_answers", "evaluation_labels")):
            return True
        if "kg_eval_labels" in spath:
            return True
    elif strict_role_and_provenance:
        return True

    return False


def sanitize_canonical_entity_record(
    entity: Dict[str, Any],
    prohibited_evidence_ids: Set[str],
    safe_evidence_by_id: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Strip prohibited evidence references and evaluation-derived metadata from a canonical entity.

    Returns None if no safe evidence references remain (entity depended solely on prohibited records).
    """
    raw_eids = [str(x).strip() for x in (entity.get("source_evidence_ids") or []) if str(x).strip()]
    safe_eids = [eid for eid in raw_eids if eid not in prohibited_evidence_ids and (not safe_evidence_by_id or eid in safe_evidence_by_id)]
    if not safe_eids:
        return None

    cleaned = dict(entity)
    cleaned["source_evidence_ids"] = safe_eids

    # Recompute safe source_names strictly from surviving safe records if catalog available
    if safe_evidence_by_id:
        safe_sources = sorted({
            str(getattr(safe_evidence_by_id[eid], "source", None) or (safe_evidence_by_id[eid].get("source") if isinstance(safe_evidence_by_id[eid], dict) else "")).split(":")[-1].lower()
            if hasattr(getattr(safe_evidence_by_id[eid], "source", None), "value") is False
            else str(getattr(safe_evidence_by_id[eid], "source").value).lower()
            for eid in safe_eids
            if eid in safe_evidence_by_id
        })
        if safe_sources:
            cleaned["source_names"] = safe_sources
    else:
        cleaned["source_names"] = [
            s for s in (cleaned.get("source_names") or [])
            if "benchmark_ground_truth" not in str(s).lower() and "evaluation" not in str(s).lower()
        ]

    # Filter prohibited aliases, quality_flags, and authoritative_refs
    cleaned["aliases"] = [
        a for a in (cleaned.get("aliases") or [])
        if "benchmark_ground_truth" not in str(a).lower()
        and "detection objective prompt" not in str(a).lower()
    ]
    cleaned["quality_flags"] = [
        fl for fl in (cleaned.get("quality_flags") or [])
        if not any(m in str(fl).lower() for m in _PROHIBITED_FLAG_MARKERS)
    ]
    if isinstance(cleaned.get("authoritative_refs"), list):
        safe_refs = []
        for ref in cleaned["authoritative_refs"]:
            if isinstance(ref, dict):
                ref_eid = str(ref.get("evidence_id") or "").strip()
                if ref_eid and ref_eid in prohibited_evidence_ids:
                    continue
                if any(m in str(ref).lower() for m in _PROHIBITED_FLAG_MARKERS):
                    continue
            safe_refs.append(ref)
        cleaned["authoritative_refs"] = safe_refs

    return cleaned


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
        prohibited_evidence_ids: Optional[Set[str]] = None,
        enforce_runtime_isolation: bool = True,
        runtime_projection_metadata: Optional[Dict[str, Any]] = None,
    ):
        self.exact_retriever = exact_retriever
        self.bm25_retriever = bm25_retriever
        self.dense_retriever = dense_retriever
        self.default_rrf_k = default_rrf_k
        self.exact_match_boost = exact_match_boost
        self.prohibited_evidence_ids: Set[str] = set(prohibited_evidence_ids or set())
        self.enforce_runtime_isolation = bool(enforce_runtime_isolation)
        self.runtime_projection_metadata: Dict[str, Any] = dict(runtime_projection_metadata or {})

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

        # Defense-in-depth runtime filter: strip prohibited records BEFORE fusion & top_k selection
        blocked_runtime_eids: List[str] = []
        if self.enforce_runtime_isolation:
            catalog_lookup: Dict[str, Any] = {}
            for ret_obj in (self.exact_retriever, self.bm25_retriever, self.dense_retriever):
                ev_map = getattr(ret_obj, "evidence_by_id", None)
                if isinstance(ev_map, dict):
                    catalog_lookup.update(ev_map)

            def _filter_results(items: List[RetrievalResult]) -> List[RetrievalResult]:
                kept: List[RetrievalResult] = []
                for item in items:
                    eid = item.evidence_id
                    if eid in self.prohibited_evidence_ids:
                        blocked_runtime_eids.append(eid)
                        continue
                    cat_rec = catalog_lookup.get(eid)
                    if cat_rec is not None and is_prohibited_runtime_evidence(cat_rec, strict_role_and_provenance=False):
                        blocked_runtime_eids.append(eid)
                        continue
                    if is_prohibited_runtime_evidence(item, strict_role_and_provenance=False):
                        blocked_runtime_eids.append(eid)
                        continue
                    kept.append(item)
                return kept

            exact_results = _filter_results(exact_results)
            bm25_results = _filter_results(bm25_results)
            dense_results = _filter_results(dense_results)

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
                "runtime_blocked_count": len(set(blocked_runtime_eids)),
            },
            "runtime_isolation": {
                "enforced": self.enforce_runtime_isolation,
                "blocked_prohibited_ids": sorted(set(blocked_runtime_eids)),
                "projection_metadata": self.runtime_projection_metadata,
            },
        }

        return final_results, global_trace
