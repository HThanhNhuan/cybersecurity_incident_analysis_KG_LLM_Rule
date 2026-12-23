"""Retrieval Quality Evaluator.

Evaluates hybrid retrieval and individual retrieval ablations against the
pilot retrieval evaluation set (outputs/retrieval_v1/pilot_retrieval_eval_set.json).

Metrics computed:
- Precision@5
- Recall@5
- Recall@10
- MRR (Mean Reciprocal Rank)
- nDCG@10 (Normalized Discounted Cumulative Gain)
- Source coverage (DigitalSide, CTI-REALM, MITRE ATT&CK)
- Method contribution breakdown (% exact IOC, % BM25, % dense)

Ablation modes:
- Ablation A: BM25 only
- Ablation B: Dense only
- Ablation C: Exact + BM25
- Ablation D: Exact + Dense
- Ablation E: Hybrid RRF (Exact + BM25 + Dense)
- Ablation F: Query-Aware Weighted Hybrid

Results persisted to:
outputs/retrieval_v1_1/retrieval_v1_1_evaluation_metrics.json
"""

from __future__ import annotations

import json
import math
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.models.retrieval_result import RetrievalResult
from backend.services.bm25_retriever import BM25Retriever
from backend.services.dense_retriever import DenseRetriever
from backend.services.evidence_catalog_service import EvidenceCatalogService
from backend.services.exact_match_retriever import ExactMatchRetriever
from backend.services.hybrid_retrieval_service import HybridRetrievalService


def compute_dcg_at_k(relevance_scores: List[int], k: int = 10) -> float:
    """Compute Discounted Cumulative Gain at rank k."""
    dcg = 0.0
    for i, rel in enumerate(relevance_scores[:k], start=1):
        if rel > 0:
            dcg += float(rel) / math.log2(i + 1)
    return dcg


def compute_idcg_at_k(total_relevant: int, k: int = 10) -> float:
    """Compute Ideal Discounted Cumulative Gain at rank k."""
    ideal_k = min(total_relevant, k)
    idcg = 0.0
    for i in range(1, ideal_k + 1):
        idcg += 1.0 / math.log2(i + 1)
    return idcg


def evaluate_query_ranking(
    results: List[RetrievalResult],
    ground_truth_ids: Set[str],
    top_k: int = 10,
) -> Dict[str, Any]:
    """Compute retrieval evaluation metrics for a single query."""
    total_rel = len(ground_truth_ids)
    if total_rel == 0:
        return {
            "p_at_5": 0.0,
            "r_at_5": 0.0,
            "r_at_10": 0.0,
            "mrr": 0.0,
            "ndcg_at_10": 0.0,
            "hits_top_5": 0,
            "hits_top_10": 0,
            "ground_truth_count": 0,
            "sources_in_top_10": [],
            "retriever_counts_top_10": {},
        }

    binary_rels: List[int] = []
    first_rel_rank: Optional[int] = None
    sources_in_top_10: Set[str] = set()
    retriever_counts: Dict[str, int] = {}

    for i, res in enumerate(results[:top_k], start=1):
        is_rel = 1 if res.evidence_id in ground_truth_ids else 0
        binary_rels.append(is_rel)
        if is_rel and first_rel_rank is None:
            first_rel_rank = i

        sources_in_top_10.add(str(res.source))
        trace = res.metadata.get("retrieval_trace", {})
        active_retrievers = trace.get("retrievers", [res.retrieval_method])
        for ret_name in active_retrievers:
            retriever_counts[ret_name] = retriever_counts.get(ret_name, 0) + 1

    hits_5 = sum(binary_rels[:5])
    hits_10 = sum(binary_rels[:10])

    p_at_5 = hits_5 / 5.0
    r_at_5 = hits_5 / float(total_rel)
    r_at_10 = hits_10 / float(total_rel)

    mrr = (1.0 / first_rel_rank) if first_rel_rank is not None else 0.0

    dcg_10 = compute_dcg_at_k(binary_rels, k=10)
    idcg_10 = compute_idcg_at_k(total_rel, k=10)
    ndcg_10 = (dcg_10 / idcg_10) if idcg_10 > 0 else 0.0

    return {
        "p_at_5": round(p_at_5, 4),
        "r_at_5": round(r_at_5, 4),
        "r_at_10": round(r_at_10, 4),
        "mrr": round(mrr, 4),
        "ndcg_at_10": round(ndcg_10, 4),
        "hits_top_5": hits_5,
        "hits_top_10": hits_10,
        "first_relevant_rank": first_rel_rank,
        "ground_truth_count": total_rel,
        "sources_in_top_10": sorted(list(sources_in_top_10)),
        "retriever_counts_top_10": retriever_counts,
    }


class RetrievalQualityEvaluator:
    """Evaluates hybrid retrieval and individual ablations across test sets."""

    ABLATION_MODES = [
        ("Ablation_A_BM25", "bm25"),
        ("Ablation_B_Dense", "dense"),
        ("Ablation_C_Exact_BM25", "exact_bm25"),
        ("Ablation_D_Exact_Dense", "exact_dense"),
        ("Ablation_E_Hybrid_RRF", "hybrid_rrf"),
        ("Ablation_F_Query_Aware_Weighted", "query_aware_weighted"),
    ]

    def __init__(
        self,
        hybrid_retriever: HybridRetrievalService,
        workspace_root: Optional[str] = None,
    ):
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.workspace_root = workspace_root
        self.hybrid_retriever = hybrid_retriever

    @classmethod
    def create_from_catalog(
        cls,
        workspace_root: Optional[str] = None,
        use_cache: bool = True,
    ) -> RetrievalQualityEvaluator:
        """Instantiate evaluator using full evidence catalog and hybrid retriever."""
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

        catalog_svc = EvidenceCatalogService(workspace_root=workspace_root)
        records = catalog_svc.load_evidence_records(use_cache=use_cache)
        canonical_entities = catalog_svc.load_canonical_entities()
        ev_to_can = catalog_svc.get_evidence_to_canonical_map(canonical_entities)
        can_map = {e["canonical_entity_id"]: e for e in canonical_entities if "canonical_entity_id" in e}

        exact_ret = ExactMatchRetriever(records, evidence_to_canonical_map=ev_to_can)
        bm25_ret = BM25Retriever(
            records,
            evidence_to_canonical_map=ev_to_can,
            canonical_entities_map=can_map,
        )
        dense_ret = DenseRetriever(
            records,
            evidence_to_canonical_map=ev_to_can,
            canonical_entities_map=can_map,
            workspace_root=workspace_root,
            use_cache=use_cache,
        )
        hybrid_svc = HybridRetrievalService(
            exact_retriever=exact_ret,
            bm25_retriever=bm25_ret,
            dense_retriever=dense_ret,
        )

        return cls(hybrid_retriever=hybrid_svc, workspace_root=workspace_root)

    def evaluate_pilot_set(
        self,
        eval_set_path: Optional[str] = None,
        save_results: bool = True,
        output_metrics_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run all 6 ablations over the pilot evaluation set and aggregate metrics."""
        if eval_set_path is None:
            eval_set_path = os.path.join(
                self.workspace_root, "outputs", "retrieval_v1", "pilot_retrieval_eval_set.json"
            )
        if output_metrics_path is None:
            output_metrics_path = os.path.join(
                self.workspace_root, "outputs", "retrieval_v1_1", "retrieval_v1_1_evaluation_metrics.json"
            )

        with open(eval_set_path, "r", encoding="utf-8") as f:
            eval_doc = json.load(f)

        queries = eval_doc.get("queries", [])
        total_queries = len(queries)

        ablations_summary: Dict[str, Any] = {}

        for label, mode in self.ABLATION_MODES:
            query_evals: List[Dict[str, Any]] = []
            source_coverage_counts: Dict[str, int] = {
                "EvidenceSource.DIGITALSIDE": 0,
                "EvidenceSource.CTI_REALM": 0,
                "EvidenceSource.MITRE_ATTACK": 0,
            }
            method_counts: Dict[str, int] = {
                "exact_match": 0,
                "bm25": 0,
                "dense": 0,
            }
            total_retrieved_in_eval = 0

            for q in queries:
                qid = q["query_id"]
                q_text = q.get("query_text", "")
                gt_ids = set(q.get("target_evidence_ids", []))

                # Format exact observables
                iocs: List[Tuple[str, str]] = []
                for obs in q.get("observables", []):
                    iocs.append((obs["type"], obs["value"]))

                attack_ids = list(q.get("expected_attack_ids", []))
                canonical_ids = list(q.get("expected_target_entities", []))

                results, trace = self.hybrid_retriever.retrieve(
                    query_text=q_text,
                    iocs=iocs,
                    attack_ids=attack_ids,
                    canonical_ids=canonical_ids,
                    top_k=10,
                    mode=mode,
                )

                q_metrics = evaluate_query_ranking(results, gt_ids, top_k=10)
                q_metrics["query_id"] = qid
                q_metrics["ticket_id"] = q.get("ticket_id")
                q_metrics["query_type"] = q.get("query_type")
                q_metrics["retrieved_count"] = len(results)
                query_evals.append(q_metrics)

                # Source coverage
                for s in q_metrics["sources_in_top_10"]:
                    for known_src in source_coverage_counts.keys():
                        if known_src in s:
                            source_coverage_counts[known_src] += 1

                # Method counts
                for m_name, count in q_metrics["retriever_counts_top_10"].items():
                    if m_name in method_counts:
                        method_counts[m_name] += count
                    else:
                        method_counts[m_name] = method_counts.get(m_name, 0) + count
                total_retrieved_in_eval += min(10, len(results))

            # Aggregate mean metrics
            n = float(total_queries) if total_queries > 0 else 1.0
            mean_p_at_5 = sum(m["p_at_5"] for m in query_evals) / n
            mean_r_at_5 = sum(m["r_at_5"] for m in query_evals) / n
            mean_r_at_10 = sum(m["r_at_10"] for m in query_evals) / n
            mean_mrr = sum(m["mrr"] for m in query_evals) / n
            mean_ndcg_at_10 = sum(m["ndcg_at_10"] for m in query_evals) / n

            # Source coverage percentages
            source_cov_pct = {
                src.replace("EvidenceSource.", "").lower(): round((cnt / n) * 100.0, 1)
                for src, cnt in source_coverage_counts.items()
            }

            # Method contribution percentages
            tot_method = float(sum(method_counts.values())) if sum(method_counts.values()) > 0 else 1.0
            method_pct = {
                k: round((v / tot_method) * 100.0, 1)
                for k, v in method_counts.items()
            }

            ablations_summary[label] = {
                "mode": mode,
                "mean_p_at_5": round(mean_p_at_5, 4),
                "mean_r_at_5": round(mean_r_at_5, 4),
                "mean_r_at_10": round(mean_r_at_10, 4),
                "mean_mrr": round(mean_mrr, 4),
                "mean_ndcg_at_10": round(mean_ndcg_at_10, 4),
                "source_coverage_pct": source_cov_pct,
                "method_contribution_pct": method_pct,
                "per_query_metrics": query_evals,
            }

        # Compute deltas for Ablation F vs baselines
        deltas: Dict[str, Any] = {}
        if "Ablation_F_Query_Aware_Weighted" in ablations_summary:
            f_summary = ablations_summary["Ablation_F_Query_Aware_Weighted"]
            for baseline_key in ("Ablation_E_Hybrid_RRF", "Ablation_C_Exact_BM25"):
                if baseline_key in ablations_summary:
                    b_summary = ablations_summary[baseline_key]
                    agg_delta = {
                        "delta_mean_p_at_5": round(f_summary["mean_p_at_5"] - b_summary["mean_p_at_5"], 4),
                        "delta_mean_r_at_5": round(f_summary["mean_r_at_5"] - b_summary["mean_r_at_5"], 4),
                        "delta_mean_r_at_10": round(f_summary["mean_r_at_10"] - b_summary["mean_r_at_10"], 4),
                        "delta_mean_mrr": round(f_summary["mean_mrr"] - b_summary["mean_mrr"], 4),
                        "delta_mean_ndcg_at_10": round(f_summary["mean_ndcg_at_10"] - b_summary["mean_ndcg_at_10"], 4),
                    }
                    pq_deltas = []
                    b_query_map = {q["query_id"]: q for q in b_summary["per_query_metrics"]}
                    for f_q in f_summary["per_query_metrics"]:
                        qid = f_q["query_id"]
                        b_q = b_query_map.get(qid, {})
                        pq_deltas.append({
                            "query_id": qid,
                            "ticket_id": f_q.get("ticket_id"),
                            "delta_p_at_5": round(f_q.get("p_at_5", 0.0) - b_q.get("p_at_5", 0.0), 4),
                            "delta_r_at_5": round(f_q.get("r_at_5", 0.0) - b_q.get("r_at_5", 0.0), 4),
                            "delta_r_at_10": round(f_q.get("r_at_10", 0.0) - b_q.get("r_at_10", 0.0), 4),
                            "delta_mrr": round(f_q.get("mrr", 0.0) - b_q.get("mrr", 0.0), 4),
                            "delta_ndcg_at_10": round(f_q.get("ndcg_at_10", 0.0) - b_q.get("ndcg_at_10", 0.0), 4),
                        })
                    deltas[f"Ablation_F_vs_{baseline_key}"] = {
                        "baseline": baseline_key,
                        "aggregate_deltas": agg_delta,
                        "per_query_deltas": pq_deltas,
                    }

        payload = {
            "metadata": {
                "evaluated_at": datetime.now(timezone.utc).isoformat(),
                "pilot_eval_set": eval_set_path,
                "total_queries": total_queries,
                "milestone": "RETRIEVAL_V1_1_ERROR_ANALYSIS_FUSION_TUNING",
                "notes": "Research-grade retrieval baseline across 6 ablation modes including Query-Aware Weighted Fusion with verified ground truth and delta analysis.",
            },
            "ablations": ablations_summary,
            "deltas": deltas,
        }

        if save_results:
            os.makedirs(os.path.dirname(output_metrics_path), exist_ok=True)
            temp_path = f"{output_metrics_path}.tmp"
            with open(temp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            os.replace(temp_path, output_metrics_path)
            print(f"[+] Written retrieval evaluation metrics to: {output_metrics_path}")

        return payload


def main() -> None:
    """Run pilot retrieval evaluation and print comparison table."""
    print("=" * 80)
    print("PILOT RETRIEVAL EVALUATION: RETRIEVAL v1.1 EVALUATION & ABLATIONS")
    print("=" * 80)

    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    evaluator = RetrievalQualityEvaluator.create_from_catalog(workspace_root=workspace_root, use_cache=True)
    results = evaluator.evaluate_pilot_set()

    print("\n" + "=" * 80)
    print(f"{'Ablation':<32} {'P@5':<8} {'R@5':<8} {'R@10':<8} {'MRR':<8} {'nDCG@10':<8}")
    print("-" * 80)
    for label, data in results["ablations"].items():
        print(
            f"{label:<32} "
            f"{data['mean_p_at_5']:<8.4f} "
            f"{data['mean_r_at_5']:<8.4f} "
            f"{data['mean_r_at_10']:<8.4f} "
            f"{data['mean_mrr']:<8.4f} "
            f"{data['mean_ndcg_at_10']:<8.4f}"
        )
    print("=" * 80)

    if "deltas" in results and results["deltas"]:
        print("\n" + "=" * 80)
        print("PERFORMANCE DELTAS (Ablation F vs Baselines)")
        print("=" * 80)
        for comp_name, comp_data in results["deltas"].items():
            agg = comp_data["aggregate_deltas"]
            print(f"\n--- {comp_name} ---")
            print(
                f"  dP@5: {agg['delta_mean_p_at_5']:+.4f} | "
                f"dR@5: {agg['delta_mean_r_at_5']:+.4f} | "
                f"dR@10: {agg['delta_mean_r_at_10']:+.4f} | "
                f"dMRR: {agg['delta_mean_mrr']:+.4f} | "
                f"dnDCG@10: {agg['delta_mean_ndcg_at_10']:+.4f}"
            )
        print("=" * 80)


if __name__ == "__main__":
    main()
