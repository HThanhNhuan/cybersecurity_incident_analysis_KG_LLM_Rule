"""KG-EVAL-1: Staged Comparative Graph Evaluator.

Evaluates flat Retrieval v1.1 (Method A: FLAT-RRF) versus Knowledge Graph
expansion (Method B: KG-DET) on the human-adjudicated 10-query holdout set.

Strict Experimental Safeguards:
1. Zero benchmark-label leakage: ground truth target evidence IDs are NEVER
   passed to retrieval, graph expansion, or seed selection.
2. Ground-truth labels are supplied exclusively to the evaluation scorer
   AFTER candidate evidence bundles have been completely assembled.
3. Assert that every traversed edge is traversable and not EVALUATION_ONLY.
4. Fixed evidence candidate budget: exactly 10 evidence records evaluated per method.
5. Pre-registered traversal policy and seed_k = 3.

Design Reference: docs/KG_EVAL_PROTOCOL.md
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.graph.expansion.graph_expansion_service import (
    ExpansionResult,
    GraphExpansionService,
)
from backend.graph.expansion.traversal_policy import TraversalPolicy
from backend.graph.graph_schema import (
    EdgeConfidenceTier,
    EvidenceNode,
    GraphScope,
    RelationType,
    build_evidence_node_id,
)
from backend.graph.knowledge_graph_builder import (
    BuiltKnowledgeGraph,
    EvaluationLabelStore,
    KnowledgeGraphBuilder,
    RuntimeKnowledgeGraph,
)
from backend.models.retrieval_result import RetrievalResult
from backend.services.hybrid_retrieval_service import HybridRetrievalService


@dataclass
class QueryCandidateBundle:
    """Pre-scoring candidate bundles assembled independently of ground truth."""

    query_id: str
    ticket_id: str
    query_type: str
    flat_candidate_evidence_ids: List[str]
    kg_candidate_evidence_ids: List[str]
    retrieval_seed_ids: List[str]
    expanded_discovered_evidence_ids: List[str]
    expanded_node_count: int
    expanded_evidence_count: int
    traversed_edges_count: int
    evaluation_only_edges_traversed: int
    blocked_stats: Dict[str, int]
    max_hop_depth_reached: int
    path_explanations: List[str]
    retrieval_runtime_inputs: Dict[str, Any] = field(default_factory=dict)


@dataclass
class QueryEvaluationScore:
    """Scoring results for a single query."""

    query_id: str
    ticket_id: str
    query_type: str
    target_count: int
    ground_truth_target_ids: List[str]

    # Flat metrics
    flat_hits: int
    flat_precision_at_10: float
    flat_recall_at_10: float
    flat_complete_bundle: int

    # KG metrics
    kg_hits: int
    kg_precision_at_10: float
    kg_recall_at_10: float
    kg_complete_bundle: int

    # Deltas
    target_gain_count: int
    target_gain_recall: float

    # Feasibility
    budget_feasible: bool
    flat_budget_feasible_complete: Optional[int]
    kg_budget_feasible_complete: Optional[int]

    # Diagnostics
    retrieval_seed_count: int
    expanded_node_count: int
    expanded_evidence_count: int
    evaluation_only_edges_traversed: int
    path_explanations: List[str]


@dataclass
class EvaluationAggregateSummary:
    """Aggregate comparative metrics for KG-EVAL-1."""

    total_queries: int
    valid_queries: int
    evidence_budget: int
    seed_k: int

    # Flat aggregates
    flat_mean_precision_at_10: float
    flat_mean_recall_at_10: float
    flat_complete_bundle_rate: float
    flat_budget_feasible_complete_rate: float

    # KG aggregates
    kg_mean_precision_at_10: float
    kg_mean_recall_at_10: float
    kg_complete_bundle_rate: float
    kg_budget_feasible_complete_rate: float

    # Deltas
    delta_mean_precision_at_10: float
    delta_mean_recall_at_10: float
    delta_complete_bundle_rate: float
    delta_budget_feasible_complete_rate: float

    # Classification counts
    improved_queries_count: int
    unchanged_queries_count: int
    degraded_queries_count: int

    # Safety
    total_evaluation_only_edges_traversed: int


class KGStagedEvaluator:
    """Orchestrates candidate generation and blind scoring for KG-EVAL-1."""

    DEFAULT_ANNOTATED_PATH = Path("outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json")
    DEFAULT_OUTPUT_DIR = Path("outputs/kg_eval_1_1")

    def __init__(
        self,
        runtime_graph: Optional[RuntimeKnowledgeGraph] = None,
        evaluation_label_store: Optional[EvaluationLabelStore] = None,
        graph: Optional[Union[RuntimeKnowledgeGraph, BuiltKnowledgeGraph]] = None,
        retriever: Optional[HybridRetrievalService] = None,
        traversal_policy: Optional[TraversalPolicy] = None,
        evidence_budget: int = 10,
        primary_seed_k: int = 3,
    ) -> None:
        if runtime_graph is not None:
            self.runtime_graph = runtime_graph
            self.evaluation_label_store = evaluation_label_store
        elif graph is not None:
            if isinstance(graph, RuntimeKnowledgeGraph):
                self.runtime_graph = graph
                self.evaluation_label_store = evaluation_label_store
            elif isinstance(graph, BuiltKnowledgeGraph):
                rt, es = graph.split_runtime_and_evaluation()
                self.runtime_graph = rt
                self.evaluation_label_store = evaluation_label_store or es
            else:
                raise TypeError(f"Unsupported graph type: {type(graph).__name__}")
        else:
            self.runtime_graph = None
            self.evaluation_label_store = evaluation_label_store

        self.retriever = retriever
        self.traversal_policy = traversal_policy or TraversalPolicy()
        self.evidence_budget = evidence_budget
        self.primary_seed_k = primary_seed_k

    @property
    def graph(self) -> Optional[RuntimeKnowledgeGraph]:
        """Backward compatible accessor for runtime graph."""
        return self.runtime_graph

    @graph.setter
    def graph(self, value: Optional[Union[RuntimeKnowledgeGraph, BuiltKnowledgeGraph]]) -> None:
        if value is None:
            self.runtime_graph = None
        elif isinstance(value, RuntimeKnowledgeGraph):
            self.runtime_graph = value
        elif isinstance(value, BuiltKnowledgeGraph):
            rt, es = value.split_runtime_and_evaluation()
            self.runtime_graph = rt
            if self.evaluation_label_store is None:
                self.evaluation_label_store = es
        else:
            raise TypeError(f"Unsupported graph type: {type(value).__name__}")

    def _ensure_runtime_graph(self) -> RuntimeKnowledgeGraph:
        """Lazily initialize runtime graph and evaluation label store if not provided."""
        if self.runtime_graph is None:
            builder = KnowledgeGraphBuilder()
            self.runtime_graph, es = builder.build_runtime_and_evaluation()
            if self.evaluation_label_store is None:
                self.evaluation_label_store = es
        return self.runtime_graph

    def _ensure_graph(self) -> RuntimeKnowledgeGraph:
        """Backward compatible alias for _ensure_runtime_graph."""
        return self._ensure_runtime_graph()

    def assemble_candidates_for_query(
        self,
        query_id: str,
        ticket_id: str,
        query_type: str,
        flat_results: List[RetrievalResult],
        seed_k: Optional[int] = None,
        retrieval_runtime_inputs: Optional[Dict[str, Any]] = None,
    ) -> QueryCandidateBundle:
        """Assemble candidate evidence bundles for Method A and Method B.
        
        CRITICAL: This method receives NO ground-truth labels.
        Uses exclusively isolated RuntimeKnowledgeGraph.
        """
        k = seed_k if seed_k is not None else self.primary_seed_k
        runtime_graph = self._ensure_runtime_graph()
        expansion_service = GraphExpansionService(runtime_graph)

        # 1. Method A (FLAT-RRF): Top unique evidence records up to budget
        flat_evidence_ids: List[str] = []
        for r in flat_results:
            eid = str(r.evidence_id).strip()
            if eid and eid not in flat_evidence_ids:
                flat_evidence_ids.append(eid)
            if len(flat_evidence_ids) >= self.evidence_budget:
                break

        # 2. Method B (KG-DET):
        # Step 1: Extract top-k retrieval seeds
        seed_evidence_ids: List[str] = []
        for r in flat_results[:k]:
            eid = str(r.evidence_id).strip()
            if eid and eid not in seed_evidence_ids:
                seed_evidence_ids.append(eid)

        # Step 2: Bounded graph expansion from seeds
        exp_result: ExpansionResult = expansion_service.expand(
            seed_evidence_ids=seed_evidence_ids,
            policy=self.traversal_policy,
        )

        # Verify anti-leakage invariants on traversed edges
        eval_only_count = 0
        for edge in exp_result.traversed_edges:
            assert edge.is_traversable, f"Untraversable edge traversed: {edge.edge_id}"
            assert edge.graph_scope != GraphScope.EVALUATION_ONLY, (
                f"EVALUATION_ONLY edge leaked into traversal: {edge.edge_id}"
            )
            if edge.graph_scope == GraphScope.EVALUATION_ONLY:
                eval_only_count += 1

        # Step 3: Candidate bundle construction respecting fixed budget
        kg_candidate_ids: List[str] = []

        # A: Add seeds in original retrieval order
        for sid in seed_evidence_ids:
            if sid not in kg_candidate_ids:
                kg_candidate_ids.append(sid)

        # B: Add graph-expanded evidence nodes in deterministic BFS order
        for eid in exp_result.discovered_evidence_ids:
            clean_eid = str(eid).strip()
            if clean_eid and clean_eid not in kg_candidate_ids:
                kg_candidate_ids.append(clean_eid)
            if len(kg_candidate_ids) >= self.evidence_budget:
                break

        # C: Backfill remaining slots from remaining flat results if budget allows
        if len(kg_candidate_ids) < self.evidence_budget:
            for r in flat_results:
                eid = str(r.evidence_id).strip()
                if eid and eid not in kg_candidate_ids:
                    kg_candidate_ids.append(eid)
                if len(kg_candidate_ids) >= self.evidence_budget:
                    break

        # Max hop depth reached
        max_hop = 0
        if exp_result.path_explanations:
            for p in exp_result.path_explanations:
                transitions = p.count("->") + p.count("<-")
                if transitions > max_hop:
                    max_hop = transitions

        return QueryCandidateBundle(
            query_id=query_id,
            ticket_id=ticket_id,
            query_type=query_type,
            flat_candidate_evidence_ids=flat_evidence_ids,
            kg_candidate_evidence_ids=kg_candidate_ids,
            retrieval_seed_ids=seed_evidence_ids,
            expanded_discovered_evidence_ids=exp_result.discovered_evidence_ids,
            expanded_node_count=len(exp_result.expanded_nodes),
            expanded_evidence_count=len(exp_result.discovered_evidence_ids),
            traversed_edges_count=len(exp_result.traversed_edges),
            evaluation_only_edges_traversed=eval_only_count,
            blocked_stats=exp_result.blocked_stats,
            max_hop_depth_reached=max_hop,
            path_explanations=exp_result.path_explanations,
            retrieval_runtime_inputs=retrieval_runtime_inputs or {},
        )

    def score_candidates_against_ground_truth(
        self,
        candidate_bundle: QueryCandidateBundle,
        ground_truth_target_ids: Optional[List[str]] = None,
        evaluation_label_store: Optional[EvaluationLabelStore] = None,
    ) -> QueryEvaluationScore:
        """Score candidate evidence bundles against ground truth target IDs.
        
        CRITICAL: This method runs strictly AFTER candidate generation.
        Only the scorer accesses ground truth or EvaluationLabelStore.
        """
        gt_ids = ground_truth_target_ids
        if gt_ids is None:
            active_store = evaluation_label_store or self.evaluation_label_store
            if active_store is not None:
                edges = active_store.get_scenario_target_edges(candidate_bundle.ticket_id)
                gt_ids = [
                    e.target_id.split(":", 1)[1] if e.target_id.startswith("evidence:") else e.target_id
                    for e in edges
                ]
            else:
                gt_ids = []
        gt_set = set(gt_ids)
        target_count = len(gt_set)

        # Flat scoring
        flat_hits = len(set(candidate_bundle.flat_candidate_evidence_ids) & gt_set)
        flat_p10 = flat_hits / float(self.evidence_budget)
        flat_r10 = (flat_hits / float(target_count)) if target_count > 0 else 0.0
        flat_complete = 1 if (target_count > 0 and flat_hits == target_count) else 0

        # KG scoring
        kg_hits = len(set(candidate_bundle.kg_candidate_evidence_ids) & gt_set)
        kg_p10 = kg_hits / float(self.evidence_budget)
        kg_r10 = (kg_hits / float(target_count)) if target_count > 0 else 0.0
        kg_complete = 1 if (target_count > 0 and kg_hits == target_count) else 0

        # Deltas
        delta_hits = kg_hits - flat_hits
        delta_recall = kg_r10 - flat_r10

        # Budget feasibility
        budget_feasible = target_count <= self.evidence_budget
        flat_budget_complete = flat_complete if budget_feasible else None
        kg_budget_complete = kg_complete if budget_feasible else None

        return QueryEvaluationScore(
            query_id=candidate_bundle.query_id,
            ticket_id=candidate_bundle.ticket_id,
            query_type=candidate_bundle.query_type,
            target_count=target_count,
            ground_truth_target_ids=ground_truth_target_ids,
            flat_hits=flat_hits,
            flat_precision_at_10=round(flat_p10, 4),
            flat_recall_at_10=round(flat_r10, 4),
            flat_complete_bundle=flat_complete,
            kg_hits=kg_hits,
            kg_precision_at_10=round(kg_p10, 4),
            kg_recall_at_10=round(kg_r10, 4),
            kg_complete_bundle=kg_complete,
            target_gain_count=delta_hits,
            target_gain_recall=round(delta_recall, 4),
            budget_feasible=budget_feasible,
            flat_budget_feasible_complete=flat_budget_complete,
            kg_budget_feasible_complete=kg_budget_complete,
            retrieval_seed_count=len(candidate_bundle.retrieval_seed_ids),
            expanded_node_count=candidate_bundle.expanded_node_count,
            expanded_evidence_count=candidate_bundle.expanded_evidence_count,
            evaluation_only_edges_traversed=candidate_bundle.evaluation_only_edges_traversed,
            path_explanations=candidate_bundle.path_explanations,
        )

    def compute_aggregates(
        self,
        scores: List[QueryEvaluationScore],
        seed_k: int,
    ) -> EvaluationAggregateSummary:
        """Compute summary statistics across all queries."""
        total = len(scores)
        valid = [s for s in scores if s.target_count > 0]
        n = len(valid) if valid else 1

        flat_p10 = sum(s.flat_precision_at_10 for s in valid) / float(n)
        flat_r10 = sum(s.flat_recall_at_10 for s in valid) / float(n)
        flat_comp = sum(s.flat_complete_bundle for s in valid) / float(n)

        kg_p10 = sum(s.kg_precision_at_10 for s in valid) / float(n)
        kg_r10 = sum(s.kg_recall_at_10 for s in valid) / float(n)
        kg_comp = sum(s.kg_complete_bundle for s in valid) / float(n)

        # Budget feasible complete rates (queries where target_count <= budget)
        feasible_queries = [s for s in valid if s.budget_feasible]
        n_feas = len(feasible_queries) if feasible_queries else 1
        flat_feas_comp = sum(s.flat_complete_bundle for s in feasible_queries) / float(n_feas)
        kg_feas_comp = sum(s.kg_complete_bundle for s in feasible_queries) / float(n_feas)

        # Classifications
        improved = sum(1 for s in valid if s.target_gain_count > 0)
        degraded = sum(1 for s in valid if s.target_gain_count < 0)
        unchanged = sum(1 for s in valid if s.target_gain_count == 0)

        total_eval_only = sum(s.evaluation_only_edges_traversed for s in scores)

        return EvaluationAggregateSummary(
            total_queries=total,
            valid_queries=len(valid),
            evidence_budget=self.evidence_budget,
            seed_k=seed_k,
            flat_mean_precision_at_10=round(flat_p10, 4),
            flat_mean_recall_at_10=round(flat_r10, 4),
            flat_complete_bundle_rate=round(flat_comp, 4),
            flat_budget_feasible_complete_rate=round(flat_feas_comp, 4),
            kg_mean_precision_at_10=round(kg_p10, 4),
            kg_mean_recall_at_10=round(kg_r10, 4),
            kg_complete_bundle_rate=round(kg_comp, 4),
            kg_budget_feasible_complete_rate=round(kg_feas_comp, 4),
            delta_mean_precision_at_10=round(kg_p10 - flat_p10, 4),
            delta_mean_recall_at_10=round(kg_r10 - flat_r10, 4),
            delta_complete_bundle_rate=round(kg_comp - flat_comp, 4),
            delta_budget_feasible_complete_rate=round(kg_feas_comp - flat_feas_comp, 4),
            improved_queries_count=improved,
            unchanged_queries_count=unchanged,
            degraded_queries_count=degraded,
            total_evaluation_only_edges_traversed=total_eval_only,
        )

    def evaluate_holdout_file(
        self,
        annotated_path: Optional[Path] = None,
        output_dir: Optional[Path] = None,
        retriever: Optional[HybridRetrievalService] = None,
        seed_k_list: Optional[List[int]] = None,
    ) -> Dict[str, Any]:
        """Run complete staged evaluation against annotated holdout file."""
        ann_path = Path(annotated_path) if annotated_path else self.DEFAULT_ANNOTATED_PATH
        out_path = Path(output_dir) if output_dir else self.DEFAULT_OUTPUT_DIR
        out_path.mkdir(parents=True, exist_ok=True)

        if not ann_path.exists():
            raise FileNotFoundError(f"Annotated holdout file not found: {ann_path}")

        with open(ann_path, "r", encoding="utf-8") as f:
            holdout_doc = json.load(f)

        queries = holdout_doc.get("queries", [])
        if not queries:
            raise ValueError("No queries found in annotated holdout file.")

        # Ensure retriever
        act_retriever = retriever or self.retriever
        if act_retriever is None:
            from backend.analysis.retrieval_quality_evaluator import RetrievalQualityEvaluator
            rqe = RetrievalQualityEvaluator.create_from_catalog(workspace_root=".", use_cache=True)
            act_retriever = rqe.hybrid_retriever
            self.retriever = act_retriever

        # Run primary evaluation (seed_k = self.primary_seed_k)
        primary_k = self.primary_seed_k
        query_candidates: List[QueryCandidateBundle] = []
        ground_truth_map: Dict[str, List[str]] = {}

        # -------------------------------------------------------------
        # STEP 1: Blind Candidate Bundle Generation
        # -------------------------------------------------------------
        for q in queries:
            qid = q["query_id"]
            q_text = q.get("query_text", "")
            iocs = [(obs["type"], obs["value"]) for obs in q.get("observables", [])]

            # Critical anti-leakage control (KG-EVAL-1.1):
            # Retrieval candidate generation uses ONLY runtime-safe inputs.
            # DO NOT pass expected_attack_ids, expected_target_entities, or ground truth.
            flat_results, _ = act_retriever.retrieve(
                query_text=q_text,
                iocs=iocs,
                attack_ids=[],
                canonical_ids=[],
                top_k=10,
                mode="hybrid_rrf",
            )

            runtime_inputs = {
                "query_text": q_text,
                "observables": iocs,
                "attack_ids_passed": [],
                "canonical_ids_passed": [],
            }

            # Assemble candidate bundle without looking at ground truth
            cb = self.assemble_candidates_for_query(
                query_id=qid,
                ticket_id=q.get("ticket_id", ""),
                query_type=q.get("query_type", ""),
                flat_results=flat_results,
                seed_k=primary_k,
                retrieval_runtime_inputs=runtime_inputs,
            )
            query_candidates.append(cb)

            # Save ground truth for Step 2
            mr = q.get("manual_review") or {}
            gt_list = mr.get("target_evidence_ids") or q.get("target_evidence_ids") or []
            ground_truth_map[qid] = gt_list

        # -------------------------------------------------------------
        # STEP 2: Blind Scoring Against Ground Truth Targets
        # -------------------------------------------------------------
        primary_scores: List[QueryEvaluationScore] = []
        for cb in query_candidates:
            gt_ids = ground_truth_map[cb.query_id]
            qs = self.score_candidates_against_ground_truth(cb, gt_ids)
            primary_scores.append(qs)

        primary_summary = self.compute_aggregates(primary_scores, seed_k=primary_k)

        # -------------------------------------------------------------
        # STEP 3: Sensitivity Analysis (seed_k in [1, 5])
        # -------------------------------------------------------------
        sensitivity_results: Dict[str, Any] = {}
        target_k_list = seed_k_list or [1, 5]
        for k in target_k_list:
            if k == primary_k:
                continue
            k_candidates: List[QueryCandidateBundle] = []
            for q, cb_orig in zip(queries, query_candidates):
                # Retrieve same flat results using runtime-safe inputs only
                q_text = q.get("query_text", "")
                iocs = [(obs["type"], obs["value"]) for obs in q.get("observables", [])]
                flat_results, _ = act_retriever.retrieve(
                    query_text=q_text,
                    iocs=iocs,
                    attack_ids=[],
                    canonical_ids=[],
                    top_k=10,
                    mode="hybrid_rrf",
                )
                runtime_inputs = {
                    "query_text": q_text,
                    "observables": iocs,
                    "attack_ids_passed": [],
                    "canonical_ids_passed": [],
                }
                cb_k = self.assemble_candidates_for_query(
                    query_id=q["query_id"],
                    ticket_id=q.get("ticket_id", ""),
                    query_type=q.get("query_type", ""),
                    flat_results=flat_results,
                    seed_k=k,
                    retrieval_runtime_inputs=runtime_inputs,
                )
                k_candidates.append(cb_k)

            k_scores = [
                self.score_candidates_against_ground_truth(cb_k, ground_truth_map[cb_k.query_id])
                for cb_k in k_candidates
            ]
            k_summary = self.compute_aggregates(k_scores, seed_k=k)
            sensitivity_results[f"seed_k_{k}"] = asdict(k_summary)

        # -------------------------------------------------------------
        # STEP 4: Output Artifact Generation
        # -------------------------------------------------------------
        # 1. Protocol Snapshot
        proto_file = out_path / "kg_eval_protocol_snapshot.json"
        with open(proto_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "experiment_name": "KG-EVAL-1.1: Leakage-Controlled Staged Comparative Evaluation",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "evidence_budget": self.evidence_budget,
                    "primary_seed_k": self.primary_seed_k,
                    "traversal_policy": self.traversal_policy.model_dump(mode="json"),
                    "allowed_scopes": [s.value for s in self.traversal_policy.allowed_scopes],
                    "allowed_tiers": [t.value for t in self.traversal_policy.allowed_confidence_tiers],
                },
                f,
                indent=2,
                ensure_ascii=False,
            )

        # 2. Per-Query Breakdown JSON
        per_query_file = out_path / "kg_eval_per_query.json"
        per_query_data = []
        for cb, qs in zip(query_candidates, primary_scores):
            d = asdict(qs)
            d["retrieval_runtime_inputs"] = cb.retrieval_runtime_inputs
            d["flat_candidate_evidence_ids"] = cb.flat_candidate_evidence_ids
            d["kg_candidate_evidence_ids"] = cb.kg_candidate_evidence_ids
            d["retrieval_seed_ids"] = cb.retrieval_seed_ids
            d["expanded_discovered_evidence_ids"] = cb.expanded_discovered_evidence_ids
            d["blocked_stats"] = cb.blocked_stats
            per_query_data.append(d)

        with open(per_query_file, "w", encoding="utf-8") as f:
            json.dump(per_query_data, f, indent=2, ensure_ascii=False)

        # 3. Aggregate Metrics JSON
        metrics_file = out_path / "kg_eval_metrics.json"
        metrics_doc = {
            "metadata": {
                "experiment": "KG-EVAL-1.1: Leakage-Controlled Staged Comparative Evaluation",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "annotated_benchmark": str(ann_path),
                "evidence_budget": self.evidence_budget,
                "primary_seed_k": self.primary_seed_k,
            },
            "primary_results_seed_k_3": asdict(primary_summary),
            "sensitivity_analysis": sensitivity_results,
        }
        with open(metrics_file, "w", encoding="utf-8") as f:
            json.dump(metrics_doc, f, indent=2, ensure_ascii=False)

        # 4. Human-Readable Evaluation Report (kg_eval_report.md)
        report_file = out_path / "kg_eval_report.md"
        self._write_report_markdown(report_file, primary_summary, primary_scores, sensitivity_results)

        # 5. Query-by-Query Error Analysis (kg_eval_error_analysis.md)
        error_file = out_path / "kg_eval_error_analysis.md"
        self._write_error_analysis_markdown(error_file, primary_scores, query_candidates)

        return {
            "summary": primary_summary,
            "scores": primary_scores,
            "sensitivity": sensitivity_results,
            "artifacts": {
                "protocol": proto_file,
                "per_query": per_query_file,
                "metrics": metrics_file,
                "report": report_file,
                "error_analysis": error_file,
            },
        }

    def _write_report_markdown(
        self,
        report_file: Path,
        summary: EvaluationAggregateSummary,
        scores: List[QueryEvaluationScore],
        sensitivity: Dict[str, Any],
    ) -> None:
        """Write structured markdown report."""
        lines = [
            "# KG-EVAL-1.1: Staged Comparative Evaluation Report (Leakage-Controlled)",
            "",
            f"**Date of Evaluation:** {datetime.now(timezone.utc).strftime('%B %d, %Y')}  ",
            "**Benchmark:** 10-query human-adjudicated holdout set (`pilot_retrieval_holdout_annotated.json`)  ",
            f"**Fixed Evidence Budget:** {summary.evidence_budget} evidence records  ",
            f"**Pre-Registered Seed Count:** `seed_k = {summary.seed_k}`  ",
            "",
            "---",
            "",
            "## 1. Executive Summary & Aggregate Results",
            "",
            "| Evaluation Metric | Method A (FLAT-RRF) | Method B (KG-DET) | Absolute Delta (Δ) | Relative Delta (%) |",
            "| :--- | :---: | :---: | :---: | :---: |",
            f"| **Mean Precision@10** | {summary.flat_mean_precision_at_10:.4f} | {summary.kg_mean_precision_at_10:.4f} | {summary.delta_mean_precision_at_10:+.4f} | {(summary.delta_mean_precision_at_10 / summary.flat_mean_precision_at_10 * 100 if summary.flat_mean_precision_at_10 else 0):+.2f}% |",
            f"| **Mean Recall@10** | {summary.flat_mean_recall_at_10:.4f} | {summary.kg_mean_recall_at_10:.4f} | {summary.delta_mean_recall_at_10:+.4f} | {(summary.delta_mean_recall_at_10 / summary.flat_mean_recall_at_10 * 100 if summary.flat_mean_recall_at_10 else 0):+.2f}% |",
            f"| **Complete Bundle Rate** | {summary.flat_complete_bundle_rate:.4f} | {summary.kg_complete_bundle_rate:.4f} | {summary.delta_complete_bundle_rate:+.4f} | — |",
            f"| **Budget-Feasible Complete Rate** | {summary.flat_budget_feasible_complete_rate:.4f} | {summary.kg_budget_feasible_complete_rate:.4f} | {summary.delta_budget_feasible_complete_rate:+.4f} | — |",
            "",
            f"- **Queries Improved (ΔHits > 0):** {summary.improved_queries_count} / {summary.valid_queries}",
            f"- **Queries Unchanged (ΔHits = 0):** {summary.unchanged_queries_count} / {summary.valid_queries}",
            f"- **Queries Degraded (ΔHits < 0):** {summary.degraded_queries_count} / {summary.valid_queries}",
            f"- **EVALUATION_ONLY Edges Traversed:** {summary.total_evaluation_only_edges_traversed} (Strict Invariant Verified)",
            "",
            "---",
            "",
            "## 2. Per-Query Performance Breakdown",
            "",
            "| Query ID | Type | Targets | Flat Hits | KG Hits | Flat Recall | KG Recall | ΔHits | ΔRecall | Seeds | Discovered Ev | Hop Depth | Status |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]

        for s in scores:
            if s.target_gain_count > 0:
                status = "**IMPROVED**"
            elif s.target_gain_count < 0:
                status = "*DEGRADED*"
            else:
                status = "UNCHANGED"

            lines.append(
                f"| `{s.query_id}` | {s.query_type} | {s.target_count} | {s.flat_hits} | {s.kg_hits} | {s.flat_recall_at_10:.4f} | {s.kg_recall_at_10:.4f} | {s.target_gain_count:+d} | {s.target_gain_recall:+.4f} | {s.retrieval_seed_count} | {s.expanded_evidence_count} | {s.expanded_node_count} | {status} |"
            )

        lines.extend([
            "",
            "---",
            "",
            "## 3. Seed Count Sensitivity Analysis (Descriptive)",
            "",
            "| Configuration | Mean Precision@10 | Mean Recall@10 | Complete Bundle Rate | Budget-Feasible Complete |",
            "| :--- | :---: | :---: | :---: | :---: |",
            f"| **Method A (FLAT-RRF)** | {summary.flat_mean_precision_at_10:.4f} | {summary.flat_mean_recall_at_10:.4f} | {summary.flat_complete_bundle_rate:.4f} | {summary.flat_budget_feasible_complete_rate:.4f} |",
        ])

        if "seed_k_1" in sensitivity:
            s1 = sensitivity["seed_k_1"]
            lines.append(
                f"| Method B (KG-DET, `seed_k=1`) | {s1['kg_mean_precision_at_10']:.4f} | {s1['kg_mean_recall_at_10']:.4f} | {s1['kg_complete_bundle_rate']:.4f} | {s1['kg_budget_feasible_complete_rate']:.4f} |"
            )

        lines.append(
            f"| **Method B (KG-DET, `seed_k=3` - Primary)** | **{summary.kg_mean_precision_at_10:.4f}** | **{summary.kg_mean_recall_at_10:.4f}** | **{summary.kg_complete_bundle_rate:.4f}** | **{summary.kg_budget_feasible_complete_rate:.4f}** |"
        )

        if "seed_k_5" in sensitivity:
            s5 = sensitivity["seed_k_5"]
            lines.append(
                f"| Method B (KG-DET, `seed_k=5`) | {s5['kg_mean_precision_at_10']:.4f} | {s5['kg_mean_recall_at_10']:.4f} | {s5['kg_complete_bundle_rate']:.4f} | {s5['kg_budget_feasible_complete_rate']:.4f} |"
            )

        lines.extend([
            "",
            "---",
            "",
            "## 4. Scientific Limitation Statement",
            "",
            "This staged comparative evaluation does not constitute an independent test of generalization. The query set belongs to the same broader research workflow and some failure modes were inspected during system design.",
            "",
        ])

        with open(report_file, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    def _write_error_analysis_markdown(
        self,
        error_file: Path,
        scores: List[QueryEvaluationScore],
        candidates: List[QueryCandidateBundle],
    ) -> None:
        """Write detailed query-by-query error analysis."""
        lines = [
            "# KG-EVAL-1.1: Query-by-Query Traversal & Error Analysis (Leakage-Controlled)",
            "",
            "Detailed investigation of evidence recovery mechanisms, transition paths, and budget trade-offs across all 10 staged queries.",
            "",
            "---",
            "",
        ]

        cand_map = {c.query_id: c for c in candidates}

        for s in scores:
            cb = cand_map[s.query_id]
            if s.target_gain_count > 0:
                classification = "IMPROVED"
            elif s.target_gain_count < 0:
                classification = "DEGRADED"
            else:
                classification = "UNCHANGED"

            lines.extend([
                f"## Query `{s.query_id}`: {classification}",
                "",
                f"- **Ticket ID:** `{s.ticket_id}`",
                f"- **Query Type:** `{s.query_type}`",
                f"- **Annotated Ground Truth Targets ({s.target_count}):** `{s.ground_truth_target_ids}`",
                f"- **Flat Retrieval Hits:** {s.flat_hits}/{s.target_count} (Recall: {s.flat_recall_at_10:.4f})",
                f"- **KG Expansion Hits:** {s.kg_hits}/{s.target_count} (Recall: {s.kg_recall_at_10:.4f})",
                f"- **Target Gain:** {s.target_gain_count:+d} (ΔRecall: {s.target_gain_recall:+.4f})",
                f"- **Retrieval Seeds Passed ({len(cb.retrieval_seed_ids)}):** `{cb.retrieval_seed_ids}`",
                f"- **Discovered Evidence Nodes ({len(cb.expanded_discovered_evidence_ids)}):** `{cb.expanded_discovered_evidence_ids}`",
                f"- **Blocked Stats:** `{cb.blocked_stats}`",
                "",
                "### Transition Paths Reconstructed:",
            ])

            if cb.path_explanations:
                for p in cb.path_explanations[:8]:
                    lines.append(f"- `{p}`")
                if len(cb.path_explanations) > 8:
                    lines.append(f"- *... and {len(cb.path_explanations) - 8} more transition paths*")
            else:
                lines.append("- *(No external transitions discovered)*")

            lines.extend([
                "",
                "### Analysis Summary:",
            ])

            if classification == "IMPROVED":
                lines.append(
                    f"- Bounded graph traversal successfully bridged relational links from seed evidence, discovering {s.target_gain_count} additional ground-truth evidence record(s) within the fixed 10-evidence budget."
                )
            elif classification == "DEGRADED":
                lines.append(
                    "- Graph expansion displaced relevant flat retrieval candidates that appeared at ranks seed_k+1..10 with non-target expanded evidence, reducing net precision/recall."
                )
            else:
                lines.append(
                    "- Graph expansion produced identical target hits to the flat baseline. Either seeds were already exhaustive, or missing target evidence was not reachable over traversable operational/reference edges without evaluation-only relations."
                )

            lines.extend(["", "---", ""])

        with open(error_file, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))


if __name__ == "__main__":
    evaluator = KGStagedEvaluator()
    res = evaluator.evaluate_holdout_file()
    summary = res["summary"]
    print("KG-EVAL-1.1 Complete:")
    print(f"Flat Mean Recall@10: {summary.flat_mean_recall_at_10:.4f}")
    print(f"KG Mean Recall@10:   {summary.kg_mean_recall_at_10:.4f}")
    print(f"Delta Recall@10:     {summary.delta_mean_recall_at_10:+.4f}")
    print(f"Eval-only edges traversed: {summary.total_evaluation_only_edges_traversed}")


