"""Retrieval Holdout Quality Evaluator.

Confirmatory evaluation on the independent, human-adjudicated 10-query holdout set:
outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json

Strict Scientific Guardrails:
1. Refuses evaluation if manual adjudication is incomplete (raises RuntimeError).
2. Prevents self-labeling circularity: requires authentic ground-truth labels
   established by human adjudication.
3. Preserves baseline Retrieval v1 and v1.1 metrics files bit-for-bit.
4. Outputs holdout confirmatory metrics exclusively to:
   outputs/retrieval_v1_1/retrieval_holdout_evaluation_metrics.json
5. Evaluates:
   - Ablation A: BM25 only
   - Ablation B: Dense only
   - Ablation C: Exact + BM25
   - Ablation D: Exact + Dense
   - Ablation E: Hybrid RRF (Standard baseline)
   - Ablation F: Query-Aware Weighted Hybrid (v1.1)
   Computing Precision@5, Recall@5, Recall@10, MRR, nDCG@10, and deltas.
"""

from __future__ import annotations

import json
import math
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.analysis.retrieval_holdout_review_status import get_holdout_review_status
from backend.analysis.retrieval_quality_evaluator import RetrievalQualityEvaluator, evaluate_query_ranking
from backend.models.retrieval_result import RetrievalResult
from backend.services.hybrid_retrieval_service import HybridRetrievalService


class IncompleteHoldoutAdjudicationError(RuntimeError):
    """Raised when holdout set evaluation is attempted before manual review is complete."""
    pass


class RetrievalHoldoutQualityEvaluator:
    """Evaluates hybrid retrieval methods against human-adjudicated holdout benchmark."""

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
        hybrid_retriever: Optional[HybridRetrievalService] = None,
        workspace_root: Optional[str] = None,
    ):
        if workspace_root is None:
            workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        self.workspace_root = workspace_root
        self.hybrid_retriever = hybrid_retriever

    def verify_holdout_readiness(self) -> Dict[str, Any]:
        """Check whether holdout adjudication is complete and valid.
        
        Raises IncompleteHoldoutAdjudicationError if any query remains unadjudicated.
        """
        status = get_holdout_review_status(self.workspace_root)
        if not status["is_complete"]:
            remaining = status["remaining_count"]
            total = status["total_queries"]
            reviewed = status["reviewed_count"]
            raise IncompleteHoldoutAdjudicationError(
                f"Evaluation Refused: Holdout adjudication is incomplete. "
                f"Reviewed {reviewed}/{total} queries ({remaining} remaining). "
                f"Complete manual review using 'backend.analysis.retrieval_holdout_manual_review' "
                f"before running confirmatory evaluation."
            )
        return status

    def evaluate_holdout_set(
        self,
        annotated_path: Optional[str] = None,
        output_metrics_path: Optional[str] = None,
        strict: bool = True,
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        """Execute confirmatory evaluation across all ablations on adjudicated holdout set."""
        if strict:
            self.verify_holdout_readiness()

        if annotated_path is None:
            annotated_path = os.path.join(
                self.workspace_root, "outputs", "retrieval_v1_1", "pilot_retrieval_holdout_annotated.json"
            )
        if output_metrics_path is None:
            output_metrics_path = os.path.join(
                self.workspace_root, "outputs", "retrieval_v1_1", "retrieval_holdout_evaluation_metrics.json"
            )

        if not os.path.exists(annotated_path):
            raise FileNotFoundError(f"Adjudicated holdout file not found: {annotated_path}")

        # Lazy initialize hybrid retriever if not provided
        if self.hybrid_retriever is None:
            evaluator = RetrievalQualityEvaluator.create_from_catalog(
                workspace_root=self.workspace_root, use_cache=use_cache
            )
            self.hybrid_retriever = evaluator.hybrid_retriever

        with open(annotated_path, "r", encoding="utf-8") as f:
            holdout_doc = json.load(f)

        queries = holdout_doc.get("queries", [])
        total_queries = len(queries)
        if total_queries == 0:
            raise ValueError("Holdout set contains no queries.")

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
                
                # Retrieve ground truth IDs from manual review or target_evidence_ids
                mr = q.get("manual_review") or {}
                gt_list = mr.get("target_evidence_ids")
                if gt_list is None:
                    gt_list = q.get("target_evidence_ids") or []
                gt_ids = set(gt_list)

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
                for res in results[:10]:
                    total_retrieved_in_eval += 1
                    r_trace = res.metadata.get("retrieval_trace", {})
                    retrievers = r_trace.get("retrievers", [res.retrieval_method])
                    for ret_m in retrievers:
                        if ret_m in method_counts:
                            method_counts[ret_m] += 1

            # Aggregate statistics
            mean_p5 = sum(qe["p_at_5"] for qe in query_evals) / float(total_queries)
            mean_r5 = sum(qe["r_at_5"] for qe in query_evals) / float(total_queries)
            mean_r10 = sum(qe["r_at_10"] for qe in query_evals) / float(total_queries)
            mean_mrr = sum(qe["mrr"] for qe in query_evals) / float(total_queries)
            mean_ndcg10 = sum(qe["ndcg_at_10"] for qe in query_evals) / float(total_queries)

            src_cov_pct = {
                "digitalside": round(source_coverage_counts["EvidenceSource.DIGITALSIDE"] / float(total_queries) * 100, 1),
                "cti_realm": round(source_coverage_counts["EvidenceSource.CTI_REALM"] / float(total_queries) * 100, 1),
                "mitre_attack": round(source_coverage_counts["EvidenceSource.MITRE_ATTACK"] / float(total_queries) * 100, 1),
            }

            tot_m = sum(method_counts.values()) or 1
            method_pct = {
                "exact_match": round(method_counts["exact_match"] / float(tot_m) * 100, 1),
                "bm25": round(method_counts["bm25"] / float(tot_m) * 100, 1),
                "dense": round(method_counts["dense"] / float(tot_m) * 100, 1),
            }

            ablations_summary[label] = {
                "mode": mode,
                "total_queries": total_queries,
                "mean_p_at_5": round(mean_p5, 4),
                "mean_r_at_5": round(mean_r5, 4),
                "mean_r_at_10": round(mean_r10, 4),
                "mean_mrr": round(mean_mrr, 4),
                "mean_ndcg_at_10": round(mean_ndcg10, 4),
                "source_coverage_pct": src_cov_pct,
                "method_contribution_pct": method_pct,
                "queries": query_evals,
            }

        # Calculate deltas (Ablation F vs Ablation E and Ablation F vs Ablation C)
        f_summary = ablations_summary["Ablation_F_Query_Aware_Weighted"]
        e_summary = ablations_summary["Ablation_E_Hybrid_RRF"]
        c_summary = ablations_summary["Ablation_C_Exact_BM25"]

        deltas = {
            "Ablation_F_vs_Ablation_E_Hybrid_RRF": {
                "aggregate_deltas": {
                    "delta_mean_p_at_5": round(f_summary["mean_p_at_5"] - e_summary["mean_p_at_5"], 4),
                    "delta_mean_r_at_5": round(f_summary["mean_r_at_5"] - e_summary["mean_r_at_5"], 4),
                    "delta_mean_r_at_10": round(f_summary["mean_r_at_10"] - e_summary["mean_r_at_10"], 4),
                    "delta_mean_mrr": round(f_summary["mean_mrr"] - e_summary["mean_mrr"], 4),
                    "delta_mean_ndcg_at_10": round(f_summary["mean_ndcg_at_10"] - e_summary["mean_ndcg_at_10"], 4),
                }
            },
            "Ablation_F_vs_Ablation_C_Exact_BM25": {
                "aggregate_deltas": {
                    "delta_mean_p_at_5": round(f_summary["mean_p_at_5"] - c_summary["mean_p_at_5"], 4),
                    "delta_mean_r_at_5": round(f_summary["mean_r_at_5"] - c_summary["mean_r_at_5"], 4),
                    "delta_mean_r_at_10": round(f_summary["mean_r_at_10"] - c_summary["mean_r_at_10"], 4),
                    "delta_mean_mrr": round(f_summary["mean_mrr"] - c_summary["mean_mrr"], 4),
                    "delta_mean_ndcg_at_10": round(f_summary["mean_ndcg_at_10"] - c_summary["mean_ndcg_at_10"], 4),
                }
            },
        }

        holdout_results = {
            "metadata": {
                "milestone": "RETRIEVAL_HOLDOUT_EVALUATION",
                "annotated_file": os.path.relpath(annotated_path, self.workspace_root).replace("\\", "/"),
                "evaluated_at": datetime.now(timezone.utc).isoformat(),
                "total_queries": total_queries,
            },
            "ablations": ablations_summary,
            "deltas": deltas,
        }

        # Atomically persist results
        os.makedirs(os.path.dirname(output_metrics_path), exist_ok=True)
        tmp_path = f"{output_metrics_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(holdout_results, f, indent=2)
        os.replace(tmp_path, output_metrics_path)

        print(f"[+] Holdout evaluation completed. Metrics saved to: {output_metrics_path}")
        return holdout_results


def main() -> None:
    workspace_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    evaluator = RetrievalHoldoutQualityEvaluator(workspace_root=workspace_root)
    try:
        evaluator.evaluate_holdout_set()
    except IncompleteHoldoutAdjudicationError as e:
        print(f"[!] {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
