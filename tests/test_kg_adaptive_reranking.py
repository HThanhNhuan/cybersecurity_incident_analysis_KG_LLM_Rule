"""Unit and Integration Tests for Phase KG-4A Adaptive Expansion & Joint Reranking.

Validates:
- Adaptive expansion trigger rules and explainability
- Graph candidate scoring (query similarity, seed relevance, relation priors, hop penalty)
- Joint candidate reranking (deduplication, budget preservation, provenance, displacement safety)
- Physical isolation invariants and anti-leakage poison barriers
"""

import inspect
from typing import List, Set, Tuple
import pytest

from backend.graph.adaptive.adaptive_expansion_policy import (
    AdaptiveExpansionPolicy,
    AdaptiveTriggerDecision,
)
from backend.graph.adaptive.graph_candidate_scorer import (
    GraphCandidateScoreResult,
    GraphCandidateScorer,
    RELATION_PRIORS,
)
from backend.graph.adaptive.joint_candidate_reranker import (
    JointCandidateReranker,
    JointRerankResult,
    RerankedCandidateItem,
)
from backend.graph.graph_schema import (
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
)
from backend.graph.knowledge_graph_builder import (
    EvaluationLabelStore,
    KnowledgeGraphBuilder,
    RuntimeKnowledgeGraph,
)
from backend.models.retrieval_result import RetrievalResult
from backend.analysis.kg_adaptive_evaluator import (
    KGAdaptiveEvaluator,
    RuntimeCandidateRecord,
    QueryAdaptiveEvaluationRecord,
)
from backend.graph.expansion.graph_expansion_service import GraphExpansionService


@pytest.fixture(scope="module")
def runtime_graph_and_store():
    builder = KnowledgeGraphBuilder()
    return builder.build_runtime_and_evaluation()


def test_adaptive_policy_does_not_use_evaluation_labels():
    """Verify that AdaptiveExpansionPolicy receives no evaluation labels or targets."""
    sig = inspect.signature(AdaptiveExpansionPolicy.evaluate_trigger)
    param_names = set(sig.parameters.keys())
    assert "target_evidence_ids" not in param_names
    assert "expected_attack_ids" not in param_names
    assert "expected_target_entities" not in param_names
    assert "evaluation_label_store" not in param_names


def test_strong_exact_ioc_query_can_skip_expansion():
    """Verify that an exact IOC query with dominant retrieval skips graph expansion."""
    policy = AdaptiveExpansionPolicy()
    mock_flat = [
        RetrievalResult(
            evidence_id="ev_001",
            source="digitalside",
            evidence_type="indicator",
            raw_value="1.2.3.4",
            normalized_value="1.2.3.4",
            retrieval_method="exact_match",
            raw_score=1.0,
            rank=1,
            fused_score=1.03,
        ),
        RetrievalResult(
            evidence_id="ev_002",
            source="digitalside",
            evidence_type="indicator",
            raw_value="1.2.3.4",
            normalized_value="1.2.3.4",
            retrieval_method="bm25",
            raw_score=0.5,
            rank=2,
            fused_score=0.03,
        ),
    ]

    mock_edge = KGEdge(
        edge_id="edge_mock_001",
        source_id="evidence:ev_001",
        target_id="entity:ipv4:1.2.3.4",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        provenance=EdgeProvenance(
            source_file="test",
            source_path="test",
            source_collection="test",
            loader_module="test",
        ),
    )
    rt = RuntimeKnowledgeGraph(
        nodes={},
        edges={"edge_mock_001": mock_edge},
        outgoing={"evidence:ev_001": [mock_edge]},
        incoming={},
    )

    decision = policy.evaluate_trigger(
        query_text="1.2.3.4",
        observables=[("ipv4", "1.2.3.4")],
        flat_results=mock_flat,
        seed_evidence_ids=["ev_001"],
        runtime_graph=rt,
    )

    assert not decision.is_triggered
    assert "STRONG_EXACT_IOC_MATCH" in decision.trigger_reasons
    assert decision.trigger_features["has_exact_match"] is True


def test_composite_query_can_trigger_expansion():
    """Verify that a composite, narrative query with connected seeds triggers expansion."""
    policy = AdaptiveExpansionPolicy()
    mock_flat = [
        RetrievalResult(
            evidence_id="ev_101",
            source="mitre_attack",
            evidence_type="technique",
            raw_value="PowerShell",
            normalized_value="PowerShell",
            retrieval_method="hybrid_rrf",
            raw_score=0.03,
            rank=1,
            fused_score=0.03,
        ),
    ]

    mock_edge = KGEdge(
        edge_id="edge_mock_101",
        source_id="evidence:ev_101",
        target_id="entity:technique:T1059",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        graph_scope=GraphScope.OPERATIONAL,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        provenance=EdgeProvenance(
            source_file="test",
            source_path="test",
            source_collection="test",
            loader_module="test",
        ),
    )
    rt = RuntimeKnowledgeGraph(
        nodes={},
        edges={"edge_mock_101": mock_edge},
        outgoing={"evidence:ev_101": [mock_edge]},
        incoming={},
    )

    decision = policy.evaluate_trigger(
        query_text="Adversary execution via PowerShell script and WMI command invocation",
        observables=[],
        flat_results=mock_flat,
        seed_evidence_ids=["ev_101"],
        runtime_graph=rt,
    )

    assert decision.is_triggered
    assert "COMPOSITE_RELATIONAL_INTENT" in decision.trigger_reasons
    assert decision.trigger_features["seed_graph_connected_count"] == 1


def test_graph_candidate_does_not_automatically_displace_flat_candidate():
    """Verify that a low-scoring graph candidate does not displace a solid flat candidate."""
    scorer = GraphCandidateScorer(w_query=0.40, w_seed=0.35, w_relation=0.25, hop_penalty_rate=0.15)
    reranker = JointCandidateReranker(scorer=scorer)

    mock_flat = [
        RetrievalResult(
            evidence_id=f"flat_{i:02d}",
            source="mitre_attack",
            evidence_type="observation",
            raw_value=f"Elevation bypass technique step {i}",
            normalized_value="Privilege Escalation",
            retrieval_method="hybrid_rrf",
            raw_score=0.03,
            rank=i,
            fused_score=0.03,
        )
        for i in range(1, 11)
    ]

    # Graph candidate with 2 hops and low query match
    mock_graph_node = EvidenceNode(
        node_id="evidence:graph_remote",
        evidence_id="graph_remote",
        node_type=NodeType.EVIDENCE,
        name="Remote Unrelated",
        source="digitalside",
        evidence_role="observation",
        evidence_type="indicator",
        raw_value="generic noise",
        normalized_value="noise",
        context="unrelated log trace",
    )

    rt = RuntimeKnowledgeGraph(
        nodes={"evidence:graph_remote": mock_graph_node},
        edges={},
        outgoing={},
        incoming={},
        evidence_by_id={"graph_remote": mock_graph_node},
    )

    path = "evidence:flat_03 -> EVIDENCE_REFERS_TO -> entity:t1000 <- EVIDENCE_REFERS_TO <- evidence:graph_remote"

    rerank_res = reranker.rerank(
        query_text="elevation control bypass privilege escalation",
        flat_results=mock_flat,
        discovered_evidence_ids=["graph_remote"],
        path_explanations=[path],
        seed_evidence_ids=["flat_01", "flat_02", "flat_03"],
        runtime_graph=rt,
        evidence_budget=10,
    )

    # All 10 original flat items must be retained; graph_remote must NOT displace any flat items
    assert len(rerank_res.top_k_evidence_ids) == 10
    assert "graph_remote" not in rerank_res.top_k_evidence_ids
    assert len(rerank_res.flat_items_displaced) == 0


def test_joint_reranker_deduplicates_candidates():
    """Verify that an item discovered by both flat retrieval and graph is deduplicated."""
    reranker = JointCandidateReranker()
    mock_flat = [
        RetrievalResult(
            evidence_id="shared_01",
            source="mitre_attack",
            evidence_type="observation",
            raw_value="T1059",
            normalized_value="T1059",
            retrieval_method="hybrid_rrf",
            raw_score=0.03,
            rank=1,
            fused_score=0.03,
        ),
    ]

    mock_node = EvidenceNode(
        node_id="evidence:shared_01",
        evidence_id="shared_01",
        node_type=NodeType.EVIDENCE,
        name="T1059",
        source="mitre_attack",
        evidence_role="observation",
        evidence_type="technique",
        raw_value="T1059",
        normalized_value="T1059",
    )

    rt = RuntimeKnowledgeGraph(
        nodes={"evidence:shared_01": mock_node},
        edges={},
        outgoing={},
        incoming={},
        evidence_by_id={"shared_01": mock_node},
    )

    res = reranker.rerank(
        query_text="T1059 command line",
        flat_results=mock_flat,
        discovered_evidence_ids=["shared_01"],
        path_explanations=["evidence:seed -> USES -> entity:T1059 <- EVIDENCE_REFERS_TO <- evidence:shared_01"],
        seed_evidence_ids=["seed"],
        runtime_graph=rt,
        evidence_budget=5,
    )

    assert len(res.top_k_evidence_ids) == 1
    assert res.top_k_evidence_ids == ["shared_01"]
    assert res.ranked_candidates[0].selection_reason == "CORROBORATED_FLAT_AND_GRAPH"


def test_joint_reranker_preserves_budget():
    """Verify that reranker respects evidence_budget exactly."""
    reranker = JointCandidateReranker()
    mock_flat = [
        RetrievalResult(
            evidence_id=f"flat_{i}",
            source="source",
            evidence_type="type",
            raw_value="val",
            normalized_value="val",
            retrieval_method="method",
            raw_score=0.1,
            rank=i,
            fused_score=0.1,
        )
        for i in range(1, 20)
    ]

    rt = RuntimeKnowledgeGraph(nodes={}, edges={}, outgoing={}, incoming={})

    res = reranker.rerank(
        query_text="query",
        flat_results=mock_flat,
        discovered_evidence_ids=[],
        path_explanations=[],
        seed_evidence_ids=[],
        runtime_graph=rt,
        evidence_budget=10,
    )

    assert len(res.top_k_evidence_ids) == 10


def test_joint_reranker_preserves_provenance():
    """Verify that candidate provenance and selection reasons are fully exposed."""
    reranker = JointCandidateReranker()
    mock_flat = [
        RetrievalResult(
            evidence_id="ev_prov",
            source="cti_realm",
            evidence_type="context",
            raw_value="val",
            normalized_value="val",
            retrieval_method="hybrid_rrf",
            raw_score=0.03,
            rank=1,
            fused_score=0.03,
        )
    ]

    rt = RuntimeKnowledgeGraph(nodes={}, edges={}, outgoing={}, incoming={})

    res = reranker.rerank(
        query_text="query",
        flat_results=mock_flat,
        discovered_evidence_ids=[],
        path_explanations=[],
        seed_evidence_ids=[],
        runtime_graph=rt,
        evidence_budget=10,
    )

    item = res.ranked_candidates[0]
    assert item.evidence_id == "ev_prov"
    assert item.source == "cti_realm"
    assert item.original_flat_rank == 1
    assert item.selection_reason == "FLAT_RETRIEVAL"


def test_hop_penalty_reduces_distant_candidate_score():
    """Verify that additional hops decrease graph candidate relevance score."""
    scorer = GraphCandidateScorer()

    score_1_hop = scorer.score_candidate(
        evidence_id="ev_hop1",
        query_text="Privilege Escalation",
        evidence_node=None,
        originating_seed_rank=1,
        path_explanation="seed -> EVIDENCE_REFERS_TO -> ev_hop1",
    )

    score_2_hop = scorer.score_candidate(
        evidence_id="ev_hop2",
        query_text="Privilege Escalation",
        evidence_node=None,
        originating_seed_rank=1,
        path_explanation="seed -> EVIDENCE_REFERS_TO -> entity <- EVIDENCE_REFERS_TO <- ev_hop2",
    )

    assert score_1_hop.hop_count == 1
    assert score_2_hop.hop_count == 2
    assert score_1_hop.hop_penalty == 0.0
    assert score_2_hop.hop_penalty == 0.15
    assert score_1_hop.final_graph_score > score_2_hop.final_graph_score


def test_relation_prior_affects_graph_candidate_score():
    """Verify that higher relation priors (e.g. DETECTS) produce higher scores than USES."""
    scorer = GraphCandidateScorer()

    score_detects = scorer.score_candidate(
        evidence_id="ev_det",
        query_text="query",
        originating_seed_rank=1,
        path_explanation="seed -> DETECTS -> target",
    )

    score_uses = scorer.score_candidate(
        evidence_id="ev_use",
        query_text="query",
        originating_seed_rank=1,
        path_explanation="seed -> USES -> target",
    )

    assert score_detects.relation_prior == RELATION_PRIORS[RelationType.DETECTS.value]
    assert score_uses.relation_prior == RELATION_PRIORS[RelationType.USES.value]
    assert score_detects.final_graph_score > score_uses.final_graph_score


def test_adaptive_runtime_graph_contains_no_eval_edges(runtime_graph_and_store):
    """Verify that the RuntimeKnowledgeGraph used by adaptive expansion has 0 evaluation edges."""
    rt_graph, _ = runtime_graph_and_store
    eval_edges = [e for e in rt_graph.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY]
    assert len(eval_edges) == 0

    out_eval = [e for elist in rt_graph.outgoing.values() for e in elist if e.graph_scope == GraphScope.EVALUATION_ONLY]
    in_eval = [e for elist in rt_graph.incoming.values() for e in elist if e.graph_scope == GraphScope.EVALUATION_ONLY]
    assert len(out_eval) == 0
    assert len(in_eval) == 0


def test_evaluation_label_poison_does_not_change_adaptive_candidates(runtime_graph_and_store):
    """Verify that corrupting EvaluationLabelStore does not change candidate generation in Method C or D."""
    rt_graph, eval_store = runtime_graph_and_store
    policy = AdaptiveExpansionPolicy()

    # Normal trigger evaluation
    dec_clean = policy.evaluate_trigger(
        query_text="T1548 Privilege Escalation",
        observables=[],
        flat_results=[],
        seed_evidence_ids=["ev_seed"],
        runtime_graph=rt_graph,
    )

    # Mutate evaluation labels in evaluation label store
    eval_store.evaluation_edges["fake_poison_edge"] = None

    # Re-evaluate trigger under poisoned evaluation store
    dec_poisoned = policy.evaluate_trigger(
        query_text="T1548 Privilege Escalation",
        observables=[],
        flat_results=[],
        seed_evidence_ids=["ev_seed"],
        runtime_graph=rt_graph,
    )

    assert dec_clean.is_triggered == dec_poisoned.is_triggered
    assert dec_clean.trigger_reasons == dec_poisoned.trigger_reasons
    assert dec_clean.trigger_features == dec_poisoned.trigger_features


def test_reranker_cannot_access_evaluation_label_store():
    """Verify that JointCandidateReranker does not accept EvaluationLabelStore in its methods."""
    sig = inspect.signature(JointCandidateReranker.rerank)
    param_names = set(sig.parameters.keys())
    assert "evaluation_label_store" not in param_names
    assert "evaluation_store" not in param_names
    assert "labels" not in param_names
    assert "target_evidence_ids" not in param_names


def test_evaluation_label_poison_does_not_change_adaptive_candidate_lists(runtime_graph_and_store):
    """Protocol-mandated strong poison test:
    Verify that mutating EvaluationLabelStore does NOT change Method C or Method D candidate lists,
    ordering, scores, selection reasons, or graph provenance.
    """
    rt_graph, eval_store = runtime_graph_and_store
    expansion_service = GraphExpansionService(rt_graph)
    policy = AdaptiveExpansionPolicy()
    reranker = JointCandidateReranker()

    query_text = "T1548 Abuse Elevation Control Mechanism sudo setuid bypass privilege escalation"
    mock_flat = [
        RetrievalResult(
            evidence_id=f"flat_seed_{i}",
            source="mitre_attack",
            evidence_type="technique",
            raw_value="T1548",
            normalized_value="T1548",
            retrieval_method="hybrid_rrf",
            raw_score=0.03,
            rank=i,
            fused_score=0.03,
        )
        for i in range(1, 11)
    ]
    seed_ids = [r.evidence_id for r in mock_flat[:3]]

    # Step B: Generate clean candidates
    dec_clean = policy.evaluate_trigger(
        query_text=query_text,
        observables=[],
        flat_results=mock_flat,
        seed_evidence_ids=seed_ids,
        runtime_graph=rt_graph,
    )
    exp_clean = expansion_service.expand(seed_evidence_ids=seed_ids)

    # Method C candidate list (clean)
    cand_c_clean = [r.evidence_id for r in mock_flat[:10]]
    if dec_clean.is_triggered:
        cand_c_clean = seed_ids + [eid for eid in exp_clean.discovered_evidence_ids if eid not in seed_ids]
        cand_c_clean = (cand_c_clean + [r.evidence_id for r in mock_flat if r.evidence_id not in cand_c_clean])[:10]

    # Method D candidate list (clean)
    rerank_clean = reranker.rerank(
        query_text=query_text,
        flat_results=mock_flat,
        discovered_evidence_ids=exp_clean.discovered_evidence_ids,
        path_explanations=exp_clean.path_explanations,
        seed_evidence_ids=seed_ids,
        runtime_graph=rt_graph,
        evidence_budget=10,
    )

    # Step C: Freeze clean outputs
    clean_c_ids = list(cand_c_clean)
    clean_d_ids = list(rerank_clean.top_k_evidence_ids)
    clean_d_scores = [round(c.final_score, 4) for c in rerank_clean.ranked_candidates]
    clean_d_reasons = [c.selection_reason for c in rerank_clean.ranked_candidates]
    clean_d_paths = [c.graph_path for c in rerank_clean.ranked_candidates]
    clean_trigger = (dec_clean.is_triggered, dec_clean.trigger_reasons, dec_clean.trigger_features)

    # Step D: Mutate ONLY evaluation labels in EvaluationLabelStore
    eval_store.evaluation_edges["poison_fake_edge_001"] = None
    eval_store.scenario_nodes["poison_scenario_999"] = None

    try:
        # Step E: Re-run candidate generation with identical runtime inputs
        dec_poisoned = policy.evaluate_trigger(
            query_text=query_text,
            observables=[],
            flat_results=mock_flat,
            seed_evidence_ids=seed_ids,
            runtime_graph=rt_graph,
        )
        exp_poisoned = expansion_service.expand(seed_evidence_ids=seed_ids)

        cand_c_poisoned = [r.evidence_id for r in mock_flat[:10]]
        if dec_poisoned.is_triggered:
            cand_c_poisoned = seed_ids + [eid for eid in exp_poisoned.discovered_evidence_ids if eid not in seed_ids]
            cand_c_poisoned = (cand_c_poisoned + [r.evidence_id for r in mock_flat if r.evidence_id not in cand_c_poisoned])[:10]

        rerank_poisoned = reranker.rerank(
            query_text=query_text,
            flat_results=mock_flat,
            discovered_evidence_ids=exp_poisoned.discovered_evidence_ids,
            path_explanations=exp_poisoned.path_explanations,
            seed_evidence_ids=seed_ids,
            runtime_graph=rt_graph,
            evidence_budget=10,
        )

        # Step F: Assert byte-for-byte / structurally identical
        assert cand_c_poisoned == clean_c_ids
        assert rerank_poisoned.top_k_evidence_ids == clean_d_ids
        assert [round(c.final_score, 4) for c in rerank_poisoned.ranked_candidates] == clean_d_scores
        assert [c.selection_reason for c in rerank_poisoned.ranked_candidates] == clean_d_reasons
        assert [c.graph_path for c in rerank_poisoned.ranked_candidates] == clean_d_paths
        assert (dec_poisoned.is_triggered, dec_poisoned.trigger_reasons, dec_poisoned.trigger_features) == clean_trigger
    finally:
        eval_store.evaluation_edges.pop("poison_fake_edge_001", None)
        eval_store.scenario_nodes.pop("poison_scenario_999", None)


def test_evaluation_label_poison_changes_scoring_only_not_runtime_candidates(runtime_graph_and_store):
    """Full-evaluator poison test:
    Demonstrates that poisoning evaluation benchmark labels alters evaluation metrics
    while leaving runtime candidate generation 100% identical.
    """
    rt_graph, eval_store = runtime_graph_and_store

    mock_retriever = type(
        "MockRetriever",
        (),
        {
            "retrieve": lambda *args, **kwargs: (
                [
                    RetrievalResult(
                        evidence_id=f"target_{i}",
                        source="cti_realm",
                        evidence_type="observation",
                        raw_value=f"value_{i}",
                        normalized_value=f"value_{i}",
                        retrieval_method="hybrid_rrf",
                        raw_score=0.1,
                        rank=i,
                        fused_score=0.1,
                    )
                    for i in range(1, 11)
                ],
                None,
            )
        },
    )()

    evaluator = KGAdaptiveEvaluator(
        runtime_graph=rt_graph,
        evaluation_label_store=eval_store,
        retriever=mock_retriever,
    )

    clean_query = {
        "query_id": "TEST-Q01",
        "ticket_id": "TICKET-01",
        "query_type": "attack_subtechnique",
        "query_text": "T1548 privilege escalation bypass",
        "observables": [],
        "target_evidence_ids": ["target_1", "target_2"],
        "manual_review": {"target_evidence_ids": ["target_1", "target_2"]},
    }

    poisoned_query = {
        "query_id": "TEST-Q01",
        "ticket_id": "TICKET-01",
        "query_type": "attack_subtechnique",
        "query_text": "T1548 privilege escalation bypass",
        "observables": [],
        "target_evidence_ids": ["fake_unrelated_target_999"],
        "manual_review": {"target_evidence_ids": ["fake_unrelated_target_999"]},
    }

    # Phase A on clean query
    clean_runtime_records = evaluator.generate_runtime_candidates([clean_query])
    # Phase A on poisoned query
    poisoned_runtime_records = evaluator.generate_runtime_candidates([poisoned_query])

    # Runtime candidate generation MUST be completely identical
    assert clean_runtime_records[0].method_a_candidates == poisoned_runtime_records[0].method_a_candidates
    assert clean_runtime_records[0].method_b_candidates == poisoned_runtime_records[0].method_b_candidates
    assert clean_runtime_records[0].method_c_candidates == poisoned_runtime_records[0].method_c_candidates
    assert clean_runtime_records[0].method_d_candidates == poisoned_runtime_records[0].method_d_candidates
    assert clean_runtime_records[0].adaptive_triggered == poisoned_runtime_records[0].adaptive_triggered
    assert clean_runtime_records[0].trigger_features == poisoned_runtime_records[0].trigger_features

    # Phase B on clean query
    clean_eval_records = evaluator.score_runtime_candidates(clean_runtime_records, [clean_query])
    # Phase B on poisoned query
    poisoned_eval_records = evaluator.score_runtime_candidates(poisoned_runtime_records, [poisoned_query])

    # Scoring MUST reflect the poisoned label differences
    assert clean_eval_records[0].score_a.hits == 2
    assert clean_eval_records[0].score_a.recall_at_10 == 1.0
    assert poisoned_eval_records[0].score_a.hits == 0
    assert poisoned_eval_records[0].score_a.recall_at_10 == 0.0


def test_candidate_lists_are_frozen_before_labels_are_loaded():
    """Verify that RuntimeCandidateRecord does not contain any label or score fields."""
    record_fields = set(RuntimeCandidateRecord.__dataclass_fields__.keys())
    assert "target_evidence_ids" not in record_fields
    assert "ground_truth_target_ids" not in record_fields
    assert "score_a" not in record_fields
    assert "score_d" not in record_fields
    assert "target_count" not in record_fields

