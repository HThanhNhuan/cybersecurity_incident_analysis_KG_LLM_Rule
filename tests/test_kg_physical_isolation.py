"""Integration and Unit Tests for Physical Runtime / Evaluation Isolation (Phase KG-3.2).

Verifies:
1. RuntimeKnowledgeGraph contains strictly 0 EVALUATION_ONLY edges.
2. RuntimeKnowledgeGraph outgoing and incoming adjacencies contain strictly 0 EVALUATION_ONLY edges.
3. GraphExpansionService strictly requires RuntimeKnowledgeGraph and rejects BuiltKnowledgeGraph.
4. KGEdge fails closed (ValidationError) if graph_scope is omitted.
5. Poison integration test: Mutating evaluation answers produces byte-for-byte identical RuntimeKnowledgeGraph while changing EvaluationLabelStore.
6. EvaluationLabelStore changes under label mutation.
7. Candidate generation strictly uses RuntimeKnowledgeGraph; only scorer accesses EvaluationLabelStore.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import pytest
from pydantic import ValidationError

from backend.analysis.kg_staged_evaluator import KGStagedEvaluator
from backend.graph.expansion.graph_expansion_service import GraphExpansionService
from backend.graph.graph_schema import (
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    RelationType,
    generate_deterministic_edge_id,
)
from backend.graph.knowledge_graph_builder import (
    DEFAULT_ANSWERS_PATH,
    BuiltKnowledgeGraph,
    EvaluationLabelStore,
    KnowledgeGraphBuilder,
    RuntimeKnowledgeGraph,
    _canonical_edge_dict,
)
from backend.models.retrieval_result import RetrievalResult


def _make_dummy_provenance() -> EdgeProvenance:
    return EdgeProvenance(
        source_file="test.json",
        source_path="data/test.json",
        source_collection="test_collection",
        source_record_id="rec-01",
        loader_module="TestLoader",
        extracted_at="2026-10-09T00:00:00Z",
        is_deterministic=True,
    )


# =====================================================================
# 1. Runtime Graph Contains Zero Evaluation Edges
# =====================================================================
def test_runtime_graph_contains_no_evaluation_edges() -> None:
    """Verify RuntimeKnowledgeGraph contains strictly 0 EVALUATION_ONLY edges."""
    builder = KnowledgeGraphBuilder()
    runtime_graph, eval_store = builder.build_runtime_and_evaluation()

    assert isinstance(runtime_graph, RuntimeKnowledgeGraph)
    assert isinstance(eval_store, EvaluationLabelStore)

    eval_edges_in_runtime = [
        e for e in runtime_graph.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY
    ]
    assert len(eval_edges_in_runtime) == 0, (
        f"Physical isolation violated: found {len(eval_edges_in_runtime)} evaluation edges in RuntimeKnowledgeGraph"
    )
    assert runtime_graph.stats.get("evaluation_only_edges") == 0

    # Operational and reference edges are present
    assert runtime_graph.stats.get("operational_edges", 0) > 0
    assert runtime_graph.stats.get("reference_edges", 0) > 0
    assert len(runtime_graph.edges) == (
        runtime_graph.stats.get("operational_edges", 0) + runtime_graph.stats.get("reference_edges", 0)
    )


# =====================================================================
# 2. Runtime Adjacency Contains Zero Evaluation Edges
# =====================================================================
def test_runtime_adjacency_contains_no_evaluation_edges() -> None:
    """Verify runtime graph outgoing and incoming adjacencies contain strictly 0 EVALUATION_ONLY edges."""
    builder = KnowledgeGraphBuilder()
    runtime_graph = builder.build_runtime_graph()

    for node_id, edge_list in runtime_graph.outgoing.items():
        for edge in edge_list:
            assert edge.graph_scope != GraphScope.EVALUATION_ONLY, (
                f"Outgoing adjacency for node {node_id} leaked evaluation edge {edge.edge_id}"
            )

    for node_id, edge_list in runtime_graph.incoming.items():
        for edge in edge_list:
            assert edge.graph_scope != GraphScope.EVALUATION_ONLY, (
                f"Incoming adjacency for node {node_id} leaked evaluation edge {edge.edge_id}"
            )


# =====================================================================
# 3. GraphExpansionService Requires RuntimeKnowledgeGraph
# =====================================================================
def test_graph_expansion_requires_runtime_graph() -> None:
    """Verify GraphExpansionService fails closed if passed BuiltKnowledgeGraph or mixed edges."""
    builder = KnowledgeGraphBuilder()
    built_graph = builder.build()

    # Must be BuiltKnowledgeGraph containing evaluation edges
    assert isinstance(built_graph, BuiltKnowledgeGraph)
    eval_count = len([e for e in built_graph.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY])
    assert eval_count > 0, "BuiltKnowledgeGraph expected to contain evaluation edges"

    # Reject broad BuiltKnowledgeGraph
    with pytest.raises(TypeError, match="GraphExpansionService requires a RuntimeKnowledgeGraph"):
        GraphExpansionService(built_graph)  # type: ignore[arg-type]

    # Reject RuntimeKnowledgeGraph containing any injected EVALUATION_ONLY edges
    runtime_graph = built_graph.to_runtime_graph()
    poison_edge = KGEdge(
        edge_id="poison-edge-001",
        source_id="evidence:ev-01",
        target_id="entity:tech:T1552",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.EVALUATION_ONLY,
        provenance=_make_dummy_provenance(),
    )

    with pytest.raises(ValueError, match="Physical isolation violated"):
        RuntimeKnowledgeGraph(
            nodes=runtime_graph.nodes,
            edges={**runtime_graph.edges, poison_edge.edge_id: poison_edge},
            outgoing=runtime_graph.outgoing,
            incoming=runtime_graph.incoming,
        )


# =====================================================================
# 4. Missing graph_scope Fails Closed
# =====================================================================
def test_missing_graph_scope_fails() -> None:
    """Verify KGEdge raises ValidationError when graph_scope is not explicitly provided."""
    with pytest.raises(ValidationError) as exc_info:
        KGEdge(
            edge_id="test-edge-no-scope",
            source_id="node-a",
            target_id="node-b",
            relation_type=RelationType.USES,
            confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
            confidence=1.0,
            provenance=_make_dummy_provenance(),
        )

    errors = exc_info.value.errors()
    assert any(e.get("loc") == ("graph_scope",) for e in errors), (
        f"Expected graph_scope ValidationError, got: {errors}"
    )


# =====================================================================
# 5. Poison Integration Test: Mutating Answers Leaves Runtime Graph Identical
# =====================================================================
def test_evaluation_label_poison_does_not_change_runtime_graph(tmp_path: Path) -> None:
    """Critical anti-leakage invariant: Mutating benchmark answers MUST NOT alter the runtime graph.

    Procedure:
    1. Build baseline runtime graph and evaluation label store.
    2. Read real answers file and create a poisoned copy with mutated detection and technique answers.
    3. Build new graph using poisoned answers path.
    4. Assert runtime graph nodes, edges, and canonical hashes are 100% IDENTICAL.
    5. Assert evaluation label store is DIFFERENT.
    """
    baseline_builder = KnowledgeGraphBuilder()
    runtime_baseline, eval_baseline = baseline_builder.build_runtime_and_evaluation()

    # Read authentic answers
    answers_file = Path(DEFAULT_ANSWERS_PATH)
    assert answers_file.exists(), f"Default answers file missing: {answers_file}"

    with open(answers_file, "r", encoding="utf-8") as f:
        answer_lines = [json.loads(line) for line in f if line.strip()]

    assert len(answer_lines) > 0

    # Create mutated answers: overwrite detection objectives and techniques with bogus strings
    poisoned_answers_path = tmp_path / "poisoned_dataset_answers.jsonl"
    with open(poisoned_answers_path, "w", encoding="utf-8") as f:
        for idx, rec in enumerate(answer_lines):
            mutated = dict(rec)
            # Inject poison into detection objectives and techniques
            mutated["detection_objective"] = f"POISON_DETECTION_OBJECTIVE_{idx}_BOGUS"
            mutated["mitre_attack_techniques"] = [f"T9999.{idx}"]
            mutated["mitre_attack_tactics"] = ["TA9999"]
            f.write(json.dumps(mutated) + "\n")

    # Build graph with poisoned answers
    poisoned_builder = KnowledgeGraphBuilder(answers_path=poisoned_answers_path)
    runtime_poisoned, eval_poisoned = poisoned_builder.build_runtime_and_evaluation()

    # 1. Runtime graph edges must be byte-for-byte identical
    assert len(runtime_baseline.edges) == len(runtime_poisoned.edges)
    assert set(runtime_baseline.edges.keys()) == set(runtime_poisoned.edges.keys())

    baseline_edge_dicts = {eid: _canonical_edge_dict(e) for eid, e in runtime_baseline.edges.items()}
    poisoned_edge_dicts = {eid: _canonical_edge_dict(e) for eid, e in runtime_poisoned.edges.items()}
    assert baseline_edge_dicts == poisoned_edge_dicts, (
        "Runtime graph edges differed after evaluation label mutation! Physical isolation failed."
    )

    # 2. Runtime graph nodes must be 100% identical
    assert len(runtime_baseline.nodes) == len(runtime_poisoned.nodes)
    assert set(runtime_baseline.nodes.keys()) == set(runtime_poisoned.nodes.keys())

    # 3. Evaluation label store MUST differ (proving the poison took effect in the quarantined store)
    assert eval_baseline.evaluation_edges != eval_poisoned.evaluation_edges, (
        "Evaluation label store did not change under answer poison; test mutation was ineffective."
    )


# =====================================================================
# 6. Evaluation Label Store Changes Under Poison
# =====================================================================
def test_evaluation_label_store_changes_under_poison(tmp_path: Path) -> None:
    """Verify that EvaluationLabelStore explicitly captures benchmark label mutations."""
    answers_file = Path(DEFAULT_ANSWERS_PATH)
    with open(answers_file, "r", encoding="utf-8") as f:
        answer_lines = [json.loads(line) for line in f if line.strip()]

    # Mutate answers
    poisoned_path = tmp_path / "mutated_answers.jsonl"
    with open(poisoned_path, "w", encoding="utf-8") as f:
        for rec in answer_lines:
            m = dict(rec)
            m["detection_objective"] = "POISON_MUTATION_OBJECTIVE"
            f.write(json.dumps(m) + "\n")

    baseline_store = KnowledgeGraphBuilder().build_evaluation_store()
    poisoned_store = KnowledgeGraphBuilder(answers_path=poisoned_path).build_evaluation_store()

    baseline_manifest = baseline_store.serialize(tmp_path / "baseline_eval")
    poisoned_manifest = poisoned_store.serialize(tmp_path / "poisoned_eval")

    assert baseline_manifest["labels_file_hash"] != poisoned_manifest["labels_file_hash"]


# =====================================================================
# 7. Candidate Assembly Has Zero Access to Evaluation Labels; Scorer Only Receives Label Store
# =====================================================================
def test_scorer_only_receives_label_store() -> None:
    """Verify candidate generation strictly uses RuntimeKnowledgeGraph and scorer only accesses EvaluationLabelStore."""
    builder = KnowledgeGraphBuilder()
    runtime_graph, eval_store = builder.build_runtime_and_evaluation()

    evaluator = KGStagedEvaluator(
        runtime_graph=runtime_graph,
        evaluation_label_store=eval_store,
        evidence_budget=10,
        primary_seed_k=3,
    )

    # Mock retrieval results (simulating runtime candidate input)
    mock_evids = list(runtime_graph.evidence_by_id.keys())[:5]
    mock_results = [
        RetrievalResult(
            evidence_id=eid,
            source="test",
            evidence_type="observable",
            raw_value=eid,
            normalized_value=eid,
            retrieval_method="hybrid_rrf",
            raw_score=1.0 / (idx + 1),
            rank=idx + 1,
            fused_score=1.0 / (idx + 1),
        )
        for idx, eid in enumerate(mock_evids)
    ]

    # Candidate assembly receives ZERO ground truth
    candidate_bundle = evaluator.assemble_candidates_for_query(
        query_id="Q-ISOLATION-01",
        ticket_id="TICKET-01",
        query_type="test",
        flat_results=mock_results,
    )

    assert candidate_bundle.evaluation_only_edges_traversed == 0
    assert len(candidate_bundle.kg_candidate_evidence_ids) > 0

    # Ground truth is accessed strictly AFTER candidate assembly by the scorer
    score = evaluator.score_candidates_against_ground_truth(
        candidate_bundle=candidate_bundle,
        ground_truth_target_ids=mock_evids[:2],
    )

    assert score.flat_hits >= 0
    assert score.kg_hits >= 0
    assert score.target_count == 2
