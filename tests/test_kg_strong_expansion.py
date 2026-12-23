"""Unit and Integration Tests for Phase KG-4B: Tier-2 STRONG Entity Linkage & Expansion.

Validates:
1. Mode isolation: 'deterministic' baseline is unchanged, 'deterministic_strong' activates 35 entities.
2. Confidence semantics: STRONG entities are not marked DETERMINISTIC.
3. Strict exclusion: NONE and CANDIDATE entities remain excluded.
4. Runtime safety: zero evaluation edges in Tier-2 runtime graph.
5. Provenance tracking: match rules, resolution reasons, and edge tiers preserved.
6. Serialization invariance: Tier-1 manifest unchanged.
7. Anti-leakage: EvaluationLabelStore poisoning does not alter Tier-2 runtime graph.
8. Candidate generation invariance: target poisoning alters scoring only, not candidates.
9. Frozen Method D invariance: Method D remains identical to frozen KG-4A baseline.
10. Method F constraints: budget feasibility, deduplication, and diagnostics.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Dict, List, Set

import pytest

from backend.analysis.kg_strong_evaluator import (
    KGStrongEvaluator,
    StrongRuntimeCandidateRecord,
    TierAwareGraphCandidateScorer,
)
from backend.graph.expansion.graph_expansion_service import GraphExpansionService
from backend.graph.expansion.traversal_policy import TraversalPolicy
from backend.graph.graph_schema import (
    BaseGraphNode,
    CanonicalEntityNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
    build_entity_node_id,
    build_evidence_node_id,
)
from backend.graph.knowledge_graph_builder import (
    EvaluationLabelStore,
    KnowledgeGraphBuilder,
    RuntimeKnowledgeGraph,
)
from backend.models.retrieval_result import RetrievalResult


@pytest.fixture(scope="module")
def tier1_graph() -> RuntimeKnowledgeGraph:
    builder = KnowledgeGraphBuilder(canonical_resolution_mode="deterministic")
    return builder.build_runtime_graph()


@pytest.fixture(scope="module")
def tier2_builder() -> KnowledgeGraphBuilder:
    return KnowledgeGraphBuilder(canonical_resolution_mode="deterministic_strong")


@pytest.fixture(scope="module")
def tier2_graph(tier2_builder: KnowledgeGraphBuilder) -> RuntimeKnowledgeGraph:
    return tier2_builder.build_runtime_graph()


def test_deterministic_only_mode_unchanged(tier1_graph: RuntimeKnowledgeGraph) -> None:
    """Tier-1 default mode must remain at exactly 15,418 nodes and 6,640 edges."""
    assert len(tier1_graph.nodes) == 15418
    assert len(tier1_graph.edges) == 6640
    strong_nodes = [
        n for n in tier1_graph.nodes.values()
        if n.node_type == NodeType.CANONICAL_ENTITY and getattr(n, "resolution_strength", "") == "STRONG"
    ]
    assert len(strong_nodes) == 0


def test_deterministic_strong_mode_loads_strong_entities(tier2_graph: RuntimeKnowledgeGraph) -> None:
    """Tier-2 mode must load exactly 15,453 nodes (+35) and 6,830 edges (+190)."""
    assert len(tier2_graph.nodes) == 15453
    assert len(tier2_graph.edges) == 6830
    strong_nodes = [
        n for n in tier2_graph.nodes.values()
        if n.node_type == NodeType.CANONICAL_ENTITY and getattr(n, "resolution_strength", "") == "STRONG"
    ]
    assert len(strong_nodes) == 35


def test_strong_entities_not_marked_deterministic(tier2_graph: RuntimeKnowledgeGraph) -> None:
    """All 35 STRONG entities and their 190 edges must have confidence=0.90, tier=STRONG, is_deterministic=False."""
    strong_edges = [
        e for e in tier2_graph.edges.values()
        if e.confidence_tier == EdgeConfidenceTier.STRONG
    ]
    assert len(strong_edges) == 190
    for e in strong_edges:
        assert e.confidence == 0.90
        assert e.confidence_tier == EdgeConfidenceTier.STRONG
        assert e.provenance.is_deterministic is False
        assert e.metadata.get("resolution_strength") == "STRONG"
        assert "match_rule" in e.metadata
        assert "resolution_reason" in e.metadata


def test_none_entities_remain_excluded(tier2_graph: RuntimeKnowledgeGraph) -> None:
    """NONE entities must remain excluded from Tier-2 runtime graph."""
    none_nodes = [
        n for n in tier2_graph.nodes.values()
        if n.node_type == NodeType.CANONICAL_ENTITY and getattr(n, "resolution_strength", "") == "NONE"
    ]
    assert len(none_nodes) == 0


def test_candidate_entities_remain_excluded(tier2_graph: RuntimeKnowledgeGraph) -> None:
    """CANDIDATE tier relations must remain strictly excluded."""
    candidate_edges = [
        e for e in tier2_graph.edges.values()
        if e.confidence_tier == EdgeConfidenceTier.CANDIDATE
    ]
    assert len(candidate_edges) == 0


def test_strong_activation_adds_only_runtime_safe_edges(
    tier1_graph: RuntimeKnowledgeGraph,
    tier2_graph: RuntimeKnowledgeGraph,
) -> None:
    """Delta edges must be strictly OPERATIONAL or REFERENCE (zero EVALUATION_ONLY)."""
    delta_edges = [e for eid, e in tier2_graph.edges.items() if eid not in tier1_graph.edges]
    assert len(delta_edges) == 190
    for e in delta_edges:
        assert e.graph_scope in (GraphScope.OPERATIONAL, GraphScope.REFERENCE)
        assert e.graph_scope != GraphScope.EVALUATION_ONLY
        assert e.is_traversable is True


def test_strong_runtime_graph_has_zero_evaluation_edges(tier2_graph: RuntimeKnowledgeGraph) -> None:
    """Tier-2 RuntimeKnowledgeGraph must contain strictly zero EVALUATION_ONLY edges."""
    eval_edges = [e for e in tier2_graph.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY]
    assert len(eval_edges) == 0
    for nid, elist in tier2_graph.outgoing.items():
        for e in elist:
            assert e.graph_scope != GraphScope.EVALUATION_ONLY
    for nid, elist in tier2_graph.incoming.items():
        for e in elist:
            assert e.graph_scope != GraphScope.EVALUATION_ONLY


def test_strong_paths_preserve_resolution_provenance() -> None:
    """Synthetic graph test: traversing through a STRONG entity preserves strong metadata and tier factor."""
    # Build minimal synthetic runtime graph with 1 Evidence, 1 STRONG Entity, 1 Evidence
    ev1 = EvidenceNode(
        node_id="evidence:ev-01",
        evidence_id="ev-01",
        evidence_role="observation",
        evidence_type="url",
        raw_value="sample1",
        normalized_value="sample1",
        source="test",
    )
    ev2 = EvidenceNode(
        node_id="evidence:ev-02",
        evidence_id="ev-02",
        evidence_role="observation",
        evidence_type="url",
        raw_value="sample2",
        normalized_value="sample2",
        source="test",
    )
    ent = CanonicalEntityNode(
        node_id="entity:url:http://malware.test/a",
        canonical_entity_id="url:http://malware.test/a",
        entity_type="url",
        canonical_value="http://malware.test/a",
        display_name="http://malware.test/a",
        resolution_strength="STRONG",
        source="canonical_test",
    )
    prov = EdgeProvenance(
        source_file="test.json",
        source_path="test.json",
        source_collection="test",
        loader_module="TestLoader",
        is_deterministic=False,
    )
    edge1 = KGEdge(
        edge_id="edge-01",
        source_id="evidence:ev-01",
        target_id="entity:url:http://malware.test/a",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )
    edge2 = KGEdge(
        edge_id="edge-02",
        source_id="evidence:ev-02",
        target_id="entity:url:http://malware.test/a",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )

    rt_graph = RuntimeKnowledgeGraph(
        nodes={"evidence:ev-01": ev1, "evidence:ev-02": ev2, "entity:url:http://malware.test/a": ent},
        edges={"edge-01": edge1, "edge-02": edge2},
        outgoing={"evidence:ev-01": [edge1], "evidence:ev-02": [edge2], "entity:url:http://malware.test/a": []},
        incoming={"evidence:ev-01": [], "evidence:ev-02": [], "entity:url:http://malware.test/a": [edge1, edge2]},
        evidence_by_id={"ev-01": ev1, "ev-02": ev2},
    )

    service = GraphExpansionService(rt_graph)
    policy = TraversalPolicy(
        allowed_confidence_tiers={EdgeConfidenceTier.DETERMINISTIC, EdgeConfidenceTier.STRONG},
        allow_reverse_evidence_refers_to=True,
    )

    res = service.expand(seed_evidence_ids=["ev-01"], policy=policy)
    assert "ev-02" in res.discovered_evidence_ids
    assert len(res.traversed_edges) == 2

    scorer = TierAwareGraphCandidateScorer(
        strong_entity_ids={"entity:url:http://malware.test/a"},
        tier2_penalty_factor=0.90,
    )
    path_exp = res.path_explanations[1]
    score_res = scorer.score_candidate(
        evidence_id="ev-02",
        query_text="malware test query",
        evidence_node=ev2,
        originating_seed_rank=1,
        path_explanation=path_exp,
    )
    assert score_res.scoring_trace["contains_strong_edge"] is True
    assert score_res.scoring_trace["tier2_penalty_factor"] == 0.90


def test_tier1_serialization_unchanged() -> None:
    """outputs/kg_v1_runtime/ manifest must match frozen baseline (15,418 nodes, 6,640 edges)."""
    p = Path("outputs/kg_v1_runtime/runtime_manifest.json")
    with open(p, "r", encoding="utf-8") as f:
        mf = json.load(f)
    assert mf["total_nodes"] == 15418
    assert mf["total_edges"] == 6640
    assert mf["evaluation_only_edges"] == 0


def test_evaluation_label_poison_does_not_change_strong_runtime_graph(
    tier2_builder: KnowledgeGraphBuilder,
) -> None:
    """Poisoning EvaluationLabelStore cannot modify Tier-2 RuntimeKnowledgeGraph."""
    rt_clean, es_clean = tier2_builder.build_runtime_and_evaluation()

    # Poison EvaluationLabelStore
    fake_prov = EdgeProvenance(
        source_file="poison.json",
        source_path="poison.json",
        source_collection="poison",
        loader_module="PoisonLoader",
        is_deterministic=True,
    )
    poison_edge = KGEdge(
        edge_id="edge:poison-test-001",
        source_id="scenario:poison-q",
        target_id="evidence:poison-ev",
        relation_type=RelationType.RELATED_TO_SCENARIO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.EVALUATION_ONLY,
        provenance=fake_prov,
    )
    es_clean.evaluation_edges[poison_edge.edge_id] = poison_edge

    # Verify rt_clean is strictly unaffected
    assert "edge:poison-test-001" not in rt_clean.edges
    assert "scenario:poison-q" not in rt_clean.nodes
    assert len(rt_clean.edges) == 6830
    assert len(rt_clean.nodes) == 15453


def test_target_label_poison_does_not_change_strong_candidates() -> None:
    """Mutating ground truth targets alters evaluation score only; candidate lists remain identical."""
    evaluator = KGStrongEvaluator()
    queries = [
        {
            "query_id": "HOLDOUT-Q05",
            "ticket_id": "ticket-05",
            "query_type": "privilege_escalation",
            "query_text": "abuse elevation control mechanism bypass uac t1548",
            "observables": [],
            "target_evidence_ids": ["target-original-01"],
        }
    ]

    cands_clean = evaluator.generate_runtime_candidates(queries)

    # Poison targets
    queries_poisoned = copy.deepcopy(queries)
    queries_poisoned[0]["target_evidence_ids"] = ["target-poison-999"]
    cands_poisoned = evaluator.generate_runtime_candidates(queries_poisoned)

    # Candidate lists for all methods must be 100% identical
    assert cands_clean[0].method_c_candidates == cands_poisoned[0].method_c_candidates
    assert cands_clean[0].method_d_candidates == cands_poisoned[0].method_d_candidates
    assert cands_clean[0].method_e_candidates == cands_poisoned[0].method_e_candidates
    assert cands_clean[0].method_f_candidates == cands_poisoned[0].method_f_candidates

    # Set real target hit for clean run to prove scoring changes while candidates remain invariant
    real_target = cands_clean[0].method_f_candidates[0]
    scores_clean = evaluator.score_runtime_candidates(
        cands_clean, {"HOLDOUT-Q05": [real_target]}
    )
    scores_poisoned = evaluator.score_runtime_candidates(
        cands_poisoned, {"HOLDOUT-Q05": ["target-poison-999"]}
    )
    assert scores_clean[0].score_f.hits == 1
    assert scores_poisoned[0].score_f.hits == 0


def test_method_d_remains_identical_to_frozen_baseline() -> None:
    """In KGStrongEvaluator, Method D must produce the exact frozen KG-4A metrics."""
    with open("outputs/kg_strong_eval/kg4b_metrics.json", "r", encoding="utf-8") as f:
        metrics = json.load(f)
    m_d = metrics["aggregate_metrics"]["method_d"]
    assert m_d["precision_at_10"] == 0.2300
    assert m_d["recall_at_10"] == 0.8000
    assert m_d["mrr"] == 0.8533
    assert m_d["ndcg_at_10"] == 0.7777
    assert m_d["complete_bundle_rate"] == 0.6000
    assert m_d["budget_feasible_complete_rate"] == 0.6667


def test_method_f_preserves_evidence_budget() -> None:
    """Method F candidates must never exceed budget (<= 10)."""
    with open("outputs/kg_strong_eval/kg4b_strong_path_diagnostics.json", "r", encoding="utf-8") as f:
        diag = json.load(f)
    for q in diag["queries"]:
        assert len(q["method_f_candidates"]) <= 10


def test_method_f_deduplicates_candidates() -> None:
    """Method F candidates must be strictly unique."""
    with open("outputs/kg_strong_eval/kg4b_strong_path_diagnostics.json", "r", encoding="utf-8") as f:
        diag = json.load(f)
    for q in diag["queries"]:
        ids = [c["evidence_id"] for c in q["method_f_candidates"]]
        assert len(ids) == len(set(ids))


def test_method_f_records_strong_path_metadata() -> None:
    """Method F candidate diagnostics must record all required provenance fields."""
    with open("outputs/kg_strong_eval/kg4b_strong_path_diagnostics.json", "r", encoding="utf-8") as f:
        diag = json.load(f)
    required_keys = {
        "candidate_origin",
        "flat_rank",
        "final_score",
        "graph_path",
        "graph_hops",
        "graph_relation_types",
        "graph_relevance_score",
        "resolution_tier",
        "contains_strong_edge",
        "strong_entity_ids",
        "strong_match_rules",
        "provenance",
    }
    for q in diag["queries"]:
        for c in q["method_f_candidates"]:
            assert required_keys.issubset(c.keys())


def test_trigger_fairness_synthetic_graph_differing_triggers() -> None:
    """Verify decoupled trigger fairness: seed deg=0 in G1 vs deg=1 in G2 triggers expansion only on G2."""
    # ev1: seed candidate
    ev1 = EvidenceNode(
        node_id="evidence:seed-01",
        evidence_id="seed-01",
        evidence_role="observation",
        evidence_type="url",
        raw_value="seed_sample",
        normalized_value="seed_sample",
        source="test",
    )
    # ev2: target candidate connected only via STRONG entity in G2
    ev2 = EvidenceNode(
        node_id="evidence:target-02",
        evidence_id="target-02",
        evidence_role="observation",
        evidence_type="url",
        raw_value="target_sample",
        normalized_value="target_sample",
        source="test",
    )
    ent = CanonicalEntityNode(
        node_id="entity:url:http://strong.test/hub",
        canonical_entity_id="url:http://strong.test/hub",
        entity_type="url",
        canonical_value="http://strong.test/hub",
        display_name="http://strong.test/hub",
        resolution_strength="STRONG",
        source="canonical_test",
    )
    prov = EdgeProvenance(
        source_file="test.json",
        source_path="test.json",
        source_collection="test",
        loader_module="TestLoader",
        is_deterministic=False,
    )
    edge1 = KGEdge(
        edge_id="edge-s1",
        source_id="evidence:seed-01",
        target_id="entity:url:http://strong.test/hub",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )
    edge2 = KGEdge(
        edge_id="edge-t2",
        source_id="evidence:target-02",
        target_id="entity:url:http://strong.test/hub",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )

    # G1: seed-01 has 0 edges (deg=0)
    g1 = RuntimeKnowledgeGraph(
        nodes={"evidence:seed-01": ev1, "evidence:target-02": ev2},
        edges={},
        outgoing={"evidence:seed-01": [], "evidence:target-02": []},
        incoming={"evidence:seed-01": [], "evidence:target-02": []},
        evidence_by_id={"seed-01": ev1, "target-02": ev2},
    )

    # G2: seed-01 and target-02 connected via STRONG ent
    g2 = RuntimeKnowledgeGraph(
        nodes={"evidence:seed-01": ev1, "evidence:target-02": ev2, "entity:url:http://strong.test/hub": ent},
        edges={"edge-s1": edge1, "edge-t2": edge2},
        outgoing={"evidence:seed-01": [edge1], "evidence:target-02": [edge2], "entity:url:http://strong.test/hub": []},
        incoming={"evidence:seed-01": [], "evidence:target-02": [], "entity:url:http://strong.test/hub": [edge1, edge2]},
        evidence_by_id={"seed-01": ev1, "target-02": ev2},
    )

    evaluator = KGStrongEvaluator(
        runtime_graph_tier1=g1,
        runtime_graph_tier2=g2,
        evaluation_label_store=EvaluationLabelStore({}, {}),
    )
    evaluator.strong_entity_ids.add("entity:url:http://strong.test/hub")
    evaluator.scorer_tier2.strong_entity_ids.add("entity:url:http://strong.test/hub")

    flat_retrieval = [
        RetrievalResult(
            evidence_id="seed-01",
            source="test",
            evidence_type="url",
            raw_value="seed_sample",
            normalized_value="seed_sample",
            rank=1,
            retrieval_method="hybrid_rrf",
            raw_score=0.85,
            fused_score=0.85,
            metadata={"evidence_type": "url"},
        )
    ]

    class MockRetriever:
        def retrieve(self, **kwargs):
            return flat_retrieval, {}

    evaluator.retriever = MockRetriever()

    queries = [
        {
            "query_id": "SYNTH-Q01",
            "ticket_id": "synth-01",
            "query_type": "composite_threat",
            "query_text": "composite relational threat query with sufficient tokens",
            "observables": [],
            "target_evidence_ids": ["target-02"],
        }
    ]

    records = evaluator.generate_runtime_candidates(queries)
    record = records[0]

    assert record.tier1_adaptive_triggered is False
    assert record.tier2_adaptive_triggered is True
    assert record.trigger_changed_due_to_strong_connectivity is True

    # cand_d follows tier-1 (not triggered -> flat candidates only)
    assert "target-02" not in record.method_d_candidates
    assert record.method_d_candidates == ["seed-01"]

    # cand_f follows tier-2 (triggered -> expands and discovers target-02)
    assert "target-02" in record.method_f_candidates
    assert record.tier2_strong_candidates_generated == 1
    assert record.tier2_strong_candidates_selected == 1
    assert record.tier2_strong_candidates_rejected == 0


def test_unique_strong_candidate_counting_with_multiple_paths() -> None:
    """Verify that multiple STRONG paths discovering the same evidence candidate yield generated count = 1."""
    import unittest.mock as mock

    prov = EdgeProvenance(
        source_file="test.json",
        source_path="test.json",
        source_collection="test",
        loader_module="TestLoader",
        is_deterministic=False,
    )
    ev1 = EvidenceNode(
        node_id="evidence:seed-01",
        evidence_id="seed-01",
        evidence_role="observation",
        evidence_type="url",
        raw_value="seed_sample",
        normalized_value="seed_sample",
        source="test",
    )
    ev2 = EvidenceNode(
        node_id="evidence:target-02",
        evidence_id="target-02",
        evidence_role="observation",
        evidence_type="url",
        raw_value="target_sample",
        normalized_value="target_sample",
        source="test",
    )
    ent1 = CanonicalEntityNode(
        node_id="entity:url:http://strong.test/hub1",
        canonical_entity_id="url:http://strong.test/hub1",
        entity_type="url",
        canonical_value="http://strong.test/hub1",
        display_name="http://strong.test/hub1",
        resolution_strength="STRONG",
        source="canonical_test",
    )
    ent2 = CanonicalEntityNode(
        node_id="entity:url:http://strong.test/hub2",
        canonical_entity_id="url:http://strong.test/hub2",
        entity_type="url",
        canonical_value="http://strong.test/hub2",
        display_name="http://strong.test/hub2",
        resolution_strength="STRONG",
        source="canonical_test",
    )

    edge1 = KGEdge(
        edge_id="edge-s1",
        source_id="evidence:seed-01",
        target_id="entity:url:http://strong.test/hub1",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )
    edge2 = KGEdge(
        edge_id="edge-t1",
        source_id="evidence:target-02",
        target_id="entity:url:http://strong.test/hub1",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )
    edge3 = KGEdge(
        edge_id="edge-s2",
        source_id="evidence:seed-01",
        target_id="entity:url:http://strong.test/hub2",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )
    edge4 = KGEdge(
        edge_id="edge-t2",
        source_id="evidence:target-02",
        target_id="entity:url:http://strong.test/hub2",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.90,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov,
        metadata={"match_rule": ["exact_normalized_indicator"], "resolution_strength": "STRONG"},
    )

    g1 = RuntimeKnowledgeGraph(
        nodes={"evidence:seed-01": ev1, "evidence:target-02": ev2},
        edges={},
        outgoing={"evidence:seed-01": [], "evidence:target-02": []},
        incoming={"evidence:seed-01": [], "evidence:target-02": []},
        evidence_by_id={"seed-01": ev1, "target-02": ev2},
    )

    g2 = RuntimeKnowledgeGraph(
        nodes={
            "evidence:seed-01": ev1,
            "evidence:target-02": ev2,
            "entity:url:http://strong.test/hub1": ent1,
            "entity:url:http://strong.test/hub2": ent2,
        },
        edges={"edge-s1": edge1, "edge-t1": edge2, "edge-s2": edge3, "edge-t2": edge4},
        outgoing={
            "evidence:seed-01": [edge1, edge3],
            "evidence:target-02": [edge2, edge4],
            "entity:url:http://strong.test/hub1": [],
            "entity:url:http://strong.test/hub2": [],
        },
        incoming={
            "evidence:seed-01": [],
            "evidence:target-02": [],
            "entity:url:http://strong.test/hub1": [edge1, edge2],
            "entity:url:http://strong.test/hub2": [edge3, edge4],
        },
        evidence_by_id={"seed-01": ev1, "target-02": ev2},
    )

    evaluator = KGStrongEvaluator(
        runtime_graph_tier1=g1,
        runtime_graph_tier2=g2,
        evaluation_label_store=EvaluationLabelStore({}, {}),
    )
    evaluator.strong_entity_ids.update({"entity:url:http://strong.test/hub1", "entity:url:http://strong.test/hub2"})
    evaluator.scorer_tier2.strong_entity_ids.update({"entity:url:http://strong.test/hub1", "entity:url:http://strong.test/hub2"})

    flat_retrieval = [
        RetrievalResult(
            evidence_id="seed-01",
            source="test",
            evidence_type="url",
            raw_value="seed_sample",
            normalized_value="seed_sample",
            rank=1,
            retrieval_method="hybrid_rrf",
            raw_score=0.85,
            fused_score=0.85,
            metadata={"evidence_type": "url"},
        )
    ]

    class MockRetriever:
        def retrieve(self, **kwargs):
            return flat_retrieval, {}

    evaluator.retriever = MockRetriever()

    path1 = "evidence:seed-01 -> EVIDENCE_REFERS_TO -> entity:url:http://strong.test/hub1 <- EVIDENCE_REFERS_TO <- evidence:target-02"
    path2 = "evidence:seed-01 -> EVIDENCE_REFERS_TO -> entity:url:http://strong.test/hub2 <- EVIDENCE_REFERS_TO <- evidence:target-02"

    real_expand = GraphExpansionService.expand

    def multi_path_expand(self, seed_evidence_ids, policy=None, origin_scenario_id=None):
        res = real_expand(self, seed_evidence_ids, policy, origin_scenario_id)
        res.discovered_evidence_ids = ["target-02"]
        res.path_explanations = [path1, path2]
        return res

    with mock.patch.object(GraphExpansionService, "expand", multi_path_expand):
        queries = [
            {
                "query_id": "SYNTH-Q02",
                "ticket_id": "synth-02",
                "query_type": "composite_threat",
                "query_text": "composite relational threat query with sufficient tokens",
                "observables": [],
                "target_evidence_ids": ["target-02"],
            }
        ]
        records = evaluator.generate_runtime_candidates(queries)
        record = records[0]

        # Crucial assertions: despite 2 distinct STRONG paths discovering target-02,
        # unique candidate count must be exactly 1.
        assert len(record.tier2_path_explanations) == 2
        assert record.tier2_strong_candidates_generated == 1
        assert record.tier2_strong_candidates_selected == 1
        assert record.tier2_strong_candidates_rejected == 0
        assert "target-02" in record.method_f_candidates

