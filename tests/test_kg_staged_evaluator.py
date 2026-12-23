"""Tests for KG-EVAL-1 Staged Evaluator (Phase KG-EVAL-1).

Verifies strict anti-leakage invariants, blind candidate bundle assembly,
deterministic candidate ordering, budget enforcement, and metric correctness.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import List
import pytest

from backend.analysis.kg_staged_evaluator import (
    EvaluationAggregateSummary,
    KGStagedEvaluator,
    QueryCandidateBundle,
    QueryEvaluationScore,
)
from backend.graph.expansion.traversal_policy import TraversalPolicy
from backend.graph.graph_schema import (
    BaseGraphNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
    generate_scoped_edge_id,
)
from backend.graph.knowledge_graph_builder import BuiltKnowledgeGraph
from backend.models.evidence import EvidenceSource, UnifiedEvidenceRecord
from backend.models.retrieval_result import RetrievalResult


def _create_mock_graph() -> BuiltKnowledgeGraph:
    """Build a synthetic test graph with Operational, Reference, and Evaluation-Only edges."""
    nodes = {}
    edges = {}
    outgoing = {}
    incoming = {}

    def add_node(n: BaseGraphNode) -> None:
        nodes[n.node_id] = n
        outgoing[n.node_id] = []
        incoming[n.node_id] = []

    def add_edge(
        src: str,
        rel: RelationType,
        tgt: str,
        scope: GraphScope,
        tier: EdgeConfidenceTier = EdgeConfidenceTier.DETERMINISTIC,
    ) -> KGEdge:
        eid = generate_scoped_edge_id(src, rel, tgt, scope)
        prov = EdgeProvenance(
            source_file="test.json",
            source_path="datasets/test.json",
            source_collection="test_collection",
            source_record_id="1",
            loader_module="test_loader",
        )
        edge = KGEdge(
            edge_id=eid,
            source_id=src,
            relation_type=rel,
            target_id=tgt,
            confidence_tier=tier,
            graph_scope=scope,
            provenance=prov,
        )
        edges[eid] = edge
        outgoing[src].append(edge)
        incoming[tgt].append(edge)
        return edge

    # Nodes: Seeds, Entities, Targets
    ev1 = EvidenceNode(
        node_id="evidence:EV-001",
        evidence_id="EV-001",
        evidence_role="observation",
        evidence_type="observable",
        raw_value="val1",
        normalized_value="val1",
    )
    ev2 = EvidenceNode(
        node_id="evidence:EV-002",
        evidence_id="EV-002",
        evidence_role="observation",
        evidence_type="observable",
        raw_value="val2",
        normalized_value="val2",
    )
    ev3_target = EvidenceNode(
        node_id="evidence:EV-TARGET-003",
        evidence_id="EV-TARGET-003",
        evidence_role="observation",
        evidence_type="observable",
        raw_value="val3",
        normalized_value="val3",
    )
    ev4_leaked = EvidenceNode(
        node_id="evidence:EV-LEAK-004",
        evidence_id="EV-LEAK-004",
        evidence_role="benchmark_ground_truth",
        evidence_type="observable",
        raw_value="val4",
        normalized_value="val4",
    )

    t1552 = BaseGraphNode(
        node_id="technique:T1552",
        node_type=NodeType.CANONICAL_ENTITY,
        name="T1552",
        source="mitre_attack_stix",
    )

    for n in [ev1, ev2, ev3_target, ev4_leaked, t1552]:
        add_node(n)

    # Valid traversable operational and reference edges
    # EV-001 -> T1552 (OPERATIONAL)
    add_edge("evidence:EV-001", RelationType.EVIDENCE_REFERS_TO, "technique:T1552", GraphScope.OPERATIONAL)
    # EV-TARGET-003 -> T1552 (OPERATIONAL, reachable via reverse traversal)
    add_edge("evidence:EV-TARGET-003", RelationType.EVIDENCE_REFERS_TO, "technique:T1552", GraphScope.OPERATIONAL)

    # STRICTLY EVALUATION_ONLY EDGE: EV-LEAK-004 -> T1552
    add_edge("evidence:EV-LEAK-004", RelationType.EVIDENCE_REFERS_TO, "technique:T1552", GraphScope.EVALUATION_ONLY)

    return BuiltKnowledgeGraph(
        nodes=nodes,
        edges=edges,
        outgoing=outgoing,
        incoming=incoming,
    )


def _mock_retrieval_results(ids: List[str]) -> List[RetrievalResult]:
    """Helper to create dummy RetrievalResults."""
    results = []
    for rank, eid in enumerate(ids, start=1):
        r = RetrievalResult(
            evidence_id=eid,
            source="test",
            evidence_type="indicator_network",
            raw_value=eid,
            normalized_value=eid,
            retrieval_method="hybrid_rrf",
            raw_score=1.0 / rank,
            rank=rank,
            fused_score=1.0 / rank,
        )
        results.append(r)
    return results


def test_ground_truth_not_passed_to_candidate_generation() -> None:
    """Verify assemble_candidates_for_query does not accept or depend on ground-truth targets."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=10, primary_seed_k=2)

    flat_results = _mock_retrieval_results(["EV-001", "EV-002"])

    bundle = evaluator.assemble_candidates_for_query(
        query_id="Q-TEST-01",
        ticket_id="TICKET-01",
        query_type="test",
        flat_results=flat_results,
        seed_k=2,
    )

    # Candidate bundle generated blindly
    assert isinstance(bundle, QueryCandidateBundle)
    assert "EV-001" in bundle.kg_candidate_evidence_ids
    assert "EV-TARGET-003" in bundle.kg_candidate_evidence_ids


def test_evaluation_only_edges_never_traversed() -> None:
    """Verify that EVALUATION_ONLY edges are never traversed and EV-LEAK-004 is never discovered."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=10, primary_seed_k=1)

    flat_results = _mock_retrieval_results(["EV-001"])

    bundle = evaluator.assemble_candidates_for_query(
        query_id="Q-TEST-02",
        ticket_id="TICKET-02",
        query_type="test",
        flat_results=flat_results,
        seed_k=1,
    )

    # EV-TARGET-003 reached via OPERATIONAL edge
    assert "EV-TARGET-003" in bundle.kg_candidate_evidence_ids
    # EV-LEAK-004 must NEVER be reached because its edge is quarantined into EvaluationLabelStore (Phase KG-3.2)
    assert "EV-LEAK-004" not in bundle.kg_candidate_evidence_ids
    assert bundle.evaluation_only_edges_traversed == 0
    assert evaluator.evaluation_label_store is not None
    assert len(evaluator.evaluation_label_store.evaluation_edges) >= 1


def test_poisoned_labels_do_not_change_candidates() -> None:
    """Verify that mutating ground-truth labels has ZERO effect on generated candidate bundles."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=10, primary_seed_k=2)
    flat_results = _mock_retrieval_results(["EV-001", "EV-002"])

    # Run 1: Genuine labels
    bundle1 = evaluator.assemble_candidates_for_query("Q-01", "T-01", "test", flat_results)
    score1 = evaluator.score_candidates_against_ground_truth(bundle1, ["EV-TARGET-003"])

    # Run 2: Poisoned labels
    bundle2 = evaluator.assemble_candidates_for_query("Q-01", "T-01", "test", flat_results)
    score2 = evaluator.score_candidates_against_ground_truth(bundle2, ["COMPLETELY-DIFFERENT-ID-XYZ"])

    # Candidate bundles must be 100% identical byte-for-byte
    assert bundle1.kg_candidate_evidence_ids == bundle2.kg_candidate_evidence_ids
    assert bundle1.flat_candidate_evidence_ids == bundle2.flat_candidate_evidence_ids
    # Scores reflect the ground-truth change only at the scoring phase
    assert score1.kg_hits == 1
    assert score2.kg_hits == 0


def test_expected_metadata_does_not_change_candidates(tmp_path: Path) -> None:
    """Verify that expected_attack_ids and expected_target_entities in queries have ZERO effect on candidate generation."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=10, primary_seed_k=2)

    class MockRetriever:
        def retrieve(self, query_text, iocs, attack_ids, canonical_ids, top_k, mode):
            return _mock_retrieval_results(["EV-001", "EV-002"]), {}

    mock_ret = MockRetriever()

    q1 = {
        "query_id": "Q-01",
        "ticket_id": "T-01",
        "query_type": "test",
        "query_text": "sample alert",
        "observables": [],
        "expected_attack_ids": ["T1059.001"],
        "expected_target_entities": ["APT29"],
        "manual_review": {"target_evidence_ids": ["EV-TARGET-003"]},
    }
    q2 = {
        "query_id": "Q-01",
        "ticket_id": "T-01",
        "query_type": "test",
        "query_text": "sample alert",
        "observables": [],
        "expected_attack_ids": ["T9999.999", "POISON"],
        "expected_target_entities": ["POISON_ACTOR"],
        "manual_review": {"target_evidence_ids": ["EV-TARGET-003"]},
    }

    f1 = tmp_path / "q1.json"
    f2 = tmp_path / "q2.json"
    f1.write_text(json.dumps({"queries": [q1]}), encoding="utf-8")
    f2.write_text(json.dumps({"queries": [q2]}), encoding="utf-8")

    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"

    evaluator.evaluate_holdout_file(annotated_path=f1, output_dir=out1, retriever=mock_ret, seed_k_list=[1])
    evaluator.evaluate_holdout_file(annotated_path=f2, output_dir=out2, retriever=mock_ret, seed_k_list=[1])

    with open(out1 / "kg_eval_per_query.json", encoding="utf-8") as f:
        per_q1 = json.load(f)
    with open(out2 / "kg_eval_per_query.json", encoding="utf-8") as f:
        per_q2 = json.load(f)

    assert per_q1[0]["kg_candidate_evidence_ids"] == per_q2[0]["kg_candidate_evidence_ids"]
    assert per_q1[0]["flat_candidate_evidence_ids"] == per_q2[0]["flat_candidate_evidence_ids"]
    assert per_q1[0]["retrieval_runtime_inputs"]["attack_ids_passed"] == []
    assert per_q2[0]["retrieval_runtime_inputs"]["attack_ids_passed"] == []
    assert per_q1[0]["retrieval_runtime_inputs"]["canonical_ids_passed"] == []
    assert per_q2[0]["retrieval_runtime_inputs"]["canonical_ids_passed"] == []


def test_retriever_never_receives_expected_attack_ids(tmp_path: Path) -> None:
    """Verify that retriever.retrieve is never passed expected_attack_ids or canonical_ids."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=10, primary_seed_k=2)

    calls = []

    class MockRetriever:
        def retrieve(self, query_text, iocs, attack_ids, canonical_ids, top_k, mode):
            calls.append({"attack_ids": attack_ids, "canonical_ids": canonical_ids})
            return _mock_retrieval_results(["EV-001"]), {}

    mock_ret = MockRetriever()

    q = {
        "query_id": "Q-LEAK-TEST",
        "ticket_id": "T-LEAK",
        "query_type": "test",
        "query_text": "suspicious powershell",
        "observables": [{"type": "ip", "value": "1.2.3.4"}],
        "expected_attack_ids": ["T1059", "T1086"],
        "expected_target_entities": ["G0016"],
        "manual_review": {"target_evidence_ids": ["EV-001"]},
    }

    f = tmp_path / "leak_test.json"
    f.write_text(json.dumps({"queries": [q]}), encoding="utf-8")
    out = tmp_path / "leak_out"

    evaluator.evaluate_holdout_file(annotated_path=f, output_dir=out, retriever=mock_ret, seed_k_list=[1])

    assert len(calls) >= 1
    for call in calls:
        assert call["attack_ids"] == [], f"Retriever received non-empty attack_ids: {call['attack_ids']}"
        assert call["canonical_ids"] == [], f"Retriever received non-empty canonical_ids: {call['canonical_ids']}"


def test_fixed_budget_is_respected() -> None:
    """Verify candidate bundle length strictly respects the fixed evidence budget."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=3, primary_seed_k=1)

    flat_results = _mock_retrieval_results(["EV-001", "EV-A", "EV-B", "EV-C", "EV-D"])
    bundle = evaluator.assemble_candidates_for_query("Q-BUDGET", "T-BUDGET", "test", flat_results)

    assert len(bundle.kg_candidate_evidence_ids) == 3
    assert len(bundle.flat_candidate_evidence_ids) == 3


def test_deterministic_candidate_order() -> None:
    """Verify candidates are assembled in deterministic order (seeds first, then BFS discovery, then backfill)."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=5, primary_seed_k=2)

    flat_results = _mock_retrieval_results(["EV-001", "EV-002", "EV-BACKFILL-3", "EV-BACKFILL-4"])
    bundle = evaluator.assemble_candidates_for_query("Q-ORDER", "T-ORDER", "test", flat_results)

    # Order must be: [EV-001, EV-002 (seeds), EV-TARGET-003 (expanded), EV-BACKFILL-3, EV-BACKFILL-4 (backfilled)]
    assert bundle.kg_candidate_evidence_ids == [
        "EV-001",
        "EV-002",
        "EV-TARGET-003",
        "EV-BACKFILL-3",
        "EV-BACKFILL-4",
    ]


def test_duplicate_evidence_ids_are_deduplicated() -> None:
    """Verify that an evidence ID appearing in both seeds and expansion is not duplicated."""
    graph = _create_mock_graph()
    evaluator = KGStagedEvaluator(graph=graph, evidence_budget=5, primary_seed_k=2)

    # Seed list already includes EV-TARGET-003
    flat_results = _mock_retrieval_results(["EV-001", "EV-TARGET-003", "EV-BACKFILL"])
    bundle = evaluator.assemble_candidates_for_query("Q-DEDUP", "T-DEDUP", "test", flat_results)

    # EV-TARGET-003 must appear only once
    assert bundle.kg_candidate_evidence_ids.count("EV-TARGET-003") == 1


def test_q05_budget_ceiling_is_reported() -> None:
    """Verify queries with target_count > budget are tracked as not budget-feasible."""
    evaluator = KGStagedEvaluator(evidence_budget=10)

    # Query with 12 targets (like Q05)
    gt_targets = [f"TARGET-{i}" for i in range(12)]
    bundle = QueryCandidateBundle(
        query_id="HOLDOUT-Q05",
        ticket_id="TICKET-HOLD-005",
        query_type="attack_subtechnique",
        flat_candidate_evidence_ids=[f"TARGET-{i}" for i in range(10)],
        kg_candidate_evidence_ids=[f"TARGET-{i}" for i in range(10)],
        retrieval_seed_ids=["TARGET-0", "TARGET-1", "TARGET-2"],
        expanded_discovered_evidence_ids=[],
        expanded_node_count=0,
        expanded_evidence_count=0,
        traversed_edges_count=0,
        evaluation_only_edges_traversed=0,
        blocked_stats={},
        max_hop_depth_reached=0,
        path_explanations=[],
    )

    score = evaluator.score_candidates_against_ground_truth(bundle, gt_targets)

    assert score.target_count == 12
    assert score.budget_feasible is False
    assert score.flat_budget_feasible_complete is None
    assert score.kg_budget_feasible_complete is None
    # Maximum possible recall at budget 10 is 10/12 = 0.8333
    assert score.kg_recall_at_10 == round(10.0 / 12.0, 4)


def test_metric_calculation_known_fixture() -> None:
    """Verify Precision, Recall, Complete Bundle Rate, and Deltas on known fixture."""
    evaluator = KGStagedEvaluator(evidence_budget=10)

    gt_targets = ["T1", "T2", "T3", "T4"]  # 4 targets
    bundle = QueryCandidateBundle(
        query_id="Q-FIXTURE",
        ticket_id="T-FIXTURE",
        query_type="test",
        flat_candidate_evidence_ids=["T1", "T2", "X1", "X2", "X3", "X4", "X5", "X6", "X7", "X8"],  # 2 hits
        kg_candidate_evidence_ids=["T1", "T2", "T3", "X1", "X2", "X3", "X4", "X5", "X6", "X7"],    # 3 hits (+1)
        retrieval_seed_ids=["T1", "T2"],
        expanded_discovered_evidence_ids=["T3"],
        expanded_node_count=2,
        expanded_evidence_count=1,
        traversed_edges_count=2,
        evaluation_only_edges_traversed=0,
        blocked_stats={},
        max_hop_depth_reached=1,
        path_explanations=[],
    )

    score = evaluator.score_candidates_against_ground_truth(bundle, gt_targets)

    # Flat: 2 hits / 10 = 0.2000 precision, 2 / 4 = 0.5000 recall
    assert score.flat_hits == 2
    assert score.flat_precision_at_10 == 0.2000
    assert score.flat_recall_at_10 == 0.5000
    assert score.flat_complete_bundle == 0

    # KG: 3 hits / 10 = 0.3000 precision, 3 / 4 = 0.7500 recall
    assert score.kg_hits == 3
    assert score.kg_precision_at_10 == 0.3000
    assert score.kg_recall_at_10 == 0.7500
    assert score.kg_complete_bundle == 0

    # Deltas
    assert score.target_gain_count == 1
    assert score.target_gain_recall == 0.2500

    # Aggregates
    summary = evaluator.compute_aggregates([score], seed_k=2)
    assert summary.delta_mean_precision_at_10 == 0.1000
    assert summary.delta_mean_recall_at_10 == 0.2500
    assert summary.improved_queries_count == 1
    assert summary.degraded_queries_count == 0
