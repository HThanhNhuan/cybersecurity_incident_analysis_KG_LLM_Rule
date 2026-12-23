"""Unit Tests for GraphExpansionService (Phase KG-3).

Tests bounded BFS traversal, direction policies, scenario quarantine boundaries,
budget safety, and path explanation reconstruction using synthetic fixtures
WITHOUT benchmark holdout contamination (avoiding HOLDOUT-Q08).
"""

from __future__ import annotations

import pytest
from typing import Dict, List

from backend.graph.expansion.graph_expansion_service import (
    ExpansionResult,
    GraphExpansionService,
)
from backend.graph.expansion.traversal_policy import TraversalPolicy
from backend.graph.graph_schema import (
    AnalyticNode,
    BaseGraphNode,
    BenchmarkScenarioNode,
    CanonicalEntityNode,
    DetectionStrategyNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
    generate_deterministic_edge_id,
)
from backend.graph.knowledge_graph_builder import (
    BuiltKnowledgeGraph,
    RuntimeKnowledgeGraph,
)


def _make_prov(
    loader: str = "TestLoader",
    source_file: str = "test.json",
    source_rec: str = "rec-01",
    is_det: bool = True,
) -> EdgeProvenance:
    return EdgeProvenance(
        source_file=source_file,
        source_path=f"data/{source_file}",
        source_collection="test_collection",
        source_record_id=source_rec,
        loader_module=loader,
        extracted_at="2026-10-09T00:00:00Z",
        is_deterministic=is_det,
    )


def _build_synthetic_test_graph() -> RuntimeKnowledgeGraph:
    """Build isolated synthetic test graph matching CTI retrieval topology."""
    nodes: Dict[str, BaseGraphNode] = {}
    edges: Dict[str, KGEdge] = {}

    # Nodes
    ev_seed = EvidenceNode(
        node_id="evidence:ev-seed",
        evidence_id="ev-seed",
        evidence_role="observation",
        evidence_type="threat_intel",
        raw_value="T1552 indicator",
        normalized_value="t1552 indicator",
    )
    tech = CanonicalEntityNode(
        node_id="entity:attack_technique:T1552",
        canonical_entity_id="attack_technique:T1552",
        entity_type="attack_technique",
        canonical_value="T1552",
        display_name="Unsecured Credentials",
        resolution_strength="DETERMINISTIC",
    )
    tactic = CanonicalEntityNode(
        node_id="entity:attack_tactic:TA0006",
        canonical_entity_id="attack_tactic:TA0006",
        entity_type="attack_tactic",
        canonical_value="TA0006",
        display_name="Credential Access",
        resolution_strength="DETERMINISTIC",
    )
    strat = DetectionStrategyNode(
        node_id="strategy:DET0103",
        strategy_id="DET0103",
        stix_id="x-mitre-detection-strategy--0103",
        name="Strategy 0103",
    )
    analytic = AnalyticNode(
        node_id="analytic:AN0110",
        analytic_id="AN0110",
        stix_id="x-mitre-analytic--0110",
        name="Analytic 0110",
    )
    actor = CanonicalEntityNode(
        node_id="entity:threat_actor:G0007",
        canonical_entity_id="threat_actor:G0007",
        entity_type="threat_actor",
        canonical_value="G0007",
        display_name="APT28",
        resolution_strength="DETERMINISTIC",
    )
    ev_related = EvidenceNode(
        node_id="evidence:ev-related",
        evidence_id="ev-related",
        evidence_role="observation",
        evidence_type="detection_rule",
        raw_value="Auditd rule for T1552",
        normalized_value="auditd rule for t1552",
    )
    ev_eval_only = EvidenceNode(
        node_id="evidence:ev-eval-only",
        evidence_id="ev-eval-only",
        evidence_role="benchmark_ground_truth",
        evidence_type="benchmark_target",
        raw_value="Ground truth label",
        normalized_value="ground truth label",
    )
    scen_a = BenchmarkScenarioNode(
        node_id="scenario:synth_aks_01",
        task_id="synth_aks_01",
        name="Synthetic Scenario A",
    )
    scen_b = BenchmarkScenarioNode(
        node_id="scenario:synth_linux_02",
        task_id="synth_linux_02",
        name="Synthetic Scenario B",
    )

    all_nodes = [
        ev_seed,
        tech,
        tactic,
        strat,
        analytic,
        actor,
        ev_related,
        ev_eval_only,
        scen_a,
        scen_b,
    ]
    for n in all_nodes:
        nodes[n.node_id] = n

    # Edges
    def make_edge(
        src: str,
        rel: RelationType,
        tgt: str,
        scope: GraphScope = GraphScope.OPERATIONAL,
        tier: EdgeConfidenceTier = EdgeConfidenceTier.DETERMINISTIC,
        confidence: float = 1.0,
        is_det: bool = True,
    ) -> KGEdge:
        eid = generate_deterministic_edge_id(src, rel, tgt)
        return KGEdge(
            edge_id=eid,
            source_id=src,
            target_id=tgt,
            relation_type=rel,
            confidence_tier=tier,
            confidence=confidence,
            graph_scope=scope,
            provenance=_make_prov(is_det=is_det),
        )

    e1 = make_edge(ev_seed.node_id, RelationType.EVIDENCE_REFERS_TO, tech.node_id, GraphScope.OPERATIONAL)
    e2 = make_edge(tech.node_id, RelationType.BELONGS_TO, tactic.node_id, GraphScope.REFERENCE)
    e3 = make_edge(strat.node_id, RelationType.DETECTS, tech.node_id, GraphScope.REFERENCE)
    e4 = make_edge(strat.node_id, RelationType.HAS_ANALYTIC, analytic.node_id, GraphScope.REFERENCE)
    e5 = make_edge(actor.node_id, RelationType.USES, tech.node_id, GraphScope.REFERENCE)
    e6 = make_edge(ev_related.node_id, RelationType.EVIDENCE_REFERS_TO, tech.node_id, GraphScope.OPERATIONAL)
    # e7 (EVALUATION_ONLY) is quarantined to EvaluationLabelStore under Phase KG-3.2
    e8 = make_edge(scen_a.node_id, RelationType.MAPS_TO_TECHNIQUE, tech.node_id, GraphScope.OPERATIONAL)
    e9 = make_edge(scen_b.node_id, RelationType.MAPS_TO_TECHNIQUE, tech.node_id, GraphScope.OPERATIONAL)

    for e in [e1, e2, e3, e4, e5, e6, e8, e9]:
        edges[e.edge_id] = e

    # Build adjacency
    outgoing: Dict[str, List[KGEdge]] = {nid: [] for nid in nodes}
    incoming: Dict[str, List[KGEdge]] = {nid: [] for nid in nodes}
    for e in edges.values():
        outgoing[e.source_id].append(e)
        incoming[e.target_id].append(e)

    for nid in outgoing:
        outgoing[nid].sort(key=lambda x: (x.relation_type.value, x.target_id, x.edge_id))
    for nid in incoming:
        incoming[nid].sort(key=lambda x: (x.relation_type.value, x.source_id, x.edge_id))

    return RuntimeKnowledgeGraph(
        nodes=nodes,
        edges=edges,
        outgoing=outgoing,
        incoming=incoming,
        evidence_by_id={"ev-seed": ev_seed, "ev-related": ev_related, "ev-eval-only": ev_eval_only},
        canonical_entity_lookup={"T1552": tech, "TA0006": tactic, "G0007": actor},
        stats={"total_nodes": len(nodes), "total_edges": len(edges)},
    )


# =====================================================================
# 1. Evidence -> Entity
# =====================================================================
def test_evidence_to_entity() -> None:
    """Verify forward traversal from seed EvidenceNode to CanonicalEntityNode."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    res = service.expand(
        seed_evidence_ids=["ev-seed"],
        policy=TraversalPolicy(max_hops=1),
    )

    node_ids = {n.node_id for n in res.expanded_nodes}
    assert "entity:attack_technique:T1552" in node_ids
    assert len(res.traversed_edges) == 1
    assert res.traversed_edges[0].relation_type == RelationType.EVIDENCE_REFERS_TO


# =====================================================================
# 2. Entity -> related MITRE reference path
# =====================================================================
def test_entity_to_mitre_reference_path() -> None:
    """Verify forward traversal from CanonicalEntityNode to tactic via BELONGS_TO."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    res = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(max_hops=1, allow_reverse_detects=False, allow_reverse_evidence_refers_to=False),
    )

    node_ids = {n.node_id for n in res.expanded_nodes}
    assert "entity:attack_tactic:TA0006" in node_ids


# =====================================================================
# 3. Controlled reverse DETECTS
# =====================================================================
def test_controlled_reverse_detects() -> None:
    """Verify Technique <- DETECTS - Strategy -> HAS_ANALYTIC -> Analytic path."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    res = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(
            max_hops=2,
            allow_reverse_detects=True,
            allow_reverse_evidence_refers_to=False,
        ),
    )

    node_ids = {n.node_id for n in res.expanded_nodes}
    assert "strategy:DET0103" in node_ids
    assert "analytic:AN0110" in node_ids


# =====================================================================
# 4. Controlled reverse EVIDENCE_REFERS_TO
# =====================================================================
def test_controlled_reverse_evidence_refers_to() -> None:
    """Verify Entity <- EVIDENCE_REFERS_TO - Evidence discovers operational evidence."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    res = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(
            max_hops=1,
            allow_forward=False,
            allow_reverse_evidence_refers_to=True,
        ),
    )

    assert "ev-related" in res.discovered_evidence_ids
    assert "ev-seed" in res.discovered_evidence_ids


# =====================================================================
# 5. Reverse USES blocked by default
# =====================================================================
def test_reverse_uses_blocked_by_default() -> None:
    """Verify that Technique <- USES - Actor is blocked by default."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    # Default policy: allow_reverse_uses == False
    res_default = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(max_hops=1),
    )
    node_ids_default = {n.node_id for n in res_default.expanded_nodes}
    assert "entity:threat_actor:G0007" not in node_ids_default
    assert res_default.blocked_stats["blocked_reverse_uses"] > 0

    # Explicitly enabled: allow_reverse_uses == True
    res_enabled = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(max_hops=1, allow_reverse_uses=True),
    )
    node_ids_enabled = {n.node_id for n in res_enabled.expanded_nodes}
    assert "entity:threat_actor:G0007" in node_ids_enabled


# =====================================================================
# 6. Evaluation-only edge blocked
# =====================================================================
def test_evaluation_only_edge_blocked() -> None:
    """Verify that EVALUATION_ONLY edges are blocked and cannot enter RuntimeKnowledgeGraph."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    res = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(max_hops=1, allow_reverse_evidence_refers_to=True),
    )

    # ev-eval-only is not present in runtime graph and never discovered
    assert "ev-eval-only" not in res.discovered_evidence_ids

    # Attempting to instantiate RuntimeKnowledgeGraph with an EVALUATION_ONLY edge fails closed
    eval_edge = KGEdge(
        edge_id="edge-eval-poison",
        source_id="evidence:ev-eval-only",
        target_id="entity:attack_technique:T1552",
        relation_type=RelationType.EVIDENCE_REFERS_TO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.EVALUATION_ONLY,
        provenance=_make_prov(),
    )
    with pytest.raises(ValueError, match="Physical isolation violated"):
        RuntimeKnowledgeGraph(
            nodes=graph.nodes,
            edges={**graph.edges, eval_edge.edge_id: eval_edge},
            outgoing=graph.outgoing,
            incoming=graph.incoming,
        )


# =====================================================================
# 7. Cross-scenario traversal blocked
# =====================================================================
def test_cross_scenario_traversal_blocked() -> None:
    """Verify origin_scenario_id quarantine blocks traversal into another scenario."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    res = service.expand(
        seed_node_ids=["scenario:synth_aks_01"],
        policy=TraversalPolicy(
            max_hops=2,
            origin_scenario_id="synth_aks_01",
        ),
    )

    node_ids = {n.node_id for n in res.expanded_nodes}
    # T1552 is visited legitimately
    assert "entity:attack_technique:T1552" in node_ids
    # Scenario B MUST NOT be visited
    assert "scenario:synth_linux_02" not in node_ids
    assert res.blocked_stats["blocked_cross_scenario"] > 0


# =====================================================================
# 8. Cycle safety
# =====================================================================
def test_cycle_safety() -> None:
    """Verify traversal terminates safely in presence of cyclic edges."""
    nodes: Dict[str, BaseGraphNode] = {}
    edges: Dict[str, KGEdge] = {}

    n1 = CanonicalEntityNode(node_id="entity:tech:A", canonical_entity_id="tech:A", entity_type="technique", canonical_value="A", display_name="A", resolution_strength="DETERMINISTIC")
    n2 = CanonicalEntityNode(node_id="entity:tech:B", canonical_entity_id="tech:B", entity_type="technique", canonical_value="B", display_name="B", resolution_strength="DETERMINISTIC")
    nodes[n1.node_id] = n1
    nodes[n2.node_id] = n2

    e1 = KGEdge(edge_id="e-ab", source_id=n1.node_id, target_id=n2.node_id, relation_type=RelationType.SUBTECHNIQUE_OF, confidence_tier=EdgeConfidenceTier.DETERMINISTIC, graph_scope=GraphScope.REFERENCE, provenance=_make_prov())
    e2 = KGEdge(edge_id="e-ba", source_id=n2.node_id, target_id=n1.node_id, relation_type=RelationType.SUBTECHNIQUE_OF, confidence_tier=EdgeConfidenceTier.DETERMINISTIC, graph_scope=GraphScope.REFERENCE, provenance=_make_prov())
    edges[e1.edge_id] = e1
    edges[e2.edge_id] = e2

    graph = RuntimeKnowledgeGraph(
        nodes=nodes,
        edges=edges,
        outgoing={n1.node_id: [e1], n2.node_id: [e2]},
        incoming={n1.node_id: [e2], n2.node_id: [e1]},
    )
    service = GraphExpansionService(graph)

    res = service.expand(seed_node_ids=[n1.node_id], policy=TraversalPolicy(max_hops=5))
    assert len(res.expanded_nodes) == 1
    assert res.expanded_nodes[0].node_id == n2.node_id


# =====================================================================
# 9. Hop budget
# =====================================================================
def test_hop_budget() -> None:
    """Verify traversal depth strictly adheres to max_hops."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    # 1 hop from ev-seed reaches only T1552
    res_1 = service.expand(seed_evidence_ids=["ev-seed"], policy=TraversalPolicy(max_hops=1))
    assert len(res_1.expanded_nodes) == 1
    assert res_1.expanded_nodes[0].node_id == "entity:attack_technique:T1552"

    # 2 hops from ev-seed reaches T1552 and subsequent nodes
    res_2 = service.expand(seed_evidence_ids=["ev-seed"], policy=TraversalPolicy(max_hops=2))
    assert len(res_2.expanded_nodes) > 1


# =====================================================================
# 10. Node and edge budget
# =====================================================================
def test_node_and_edge_budget() -> None:
    """Verify global max_expanded_nodes and max_expanded_edges stop traversal."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    # Node budget of 1
    res_node = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(max_hops=2, max_expanded_nodes=1),
    )
    assert len(res_node.expanded_nodes) <= 1
    assert res_node.blocked_stats["blocked_budget"] > 0

    # Edge budget of 1
    res_edge = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(max_hops=2, max_expanded_edges=1),
    )
    assert len(res_edge.traversed_edges) <= 1


# =====================================================================
# 11. Deterministic output across repeated runs
# =====================================================================
def test_deterministic_output_across_repeated_runs() -> None:
    """Verify repeated executions produce byte-for-byte identical ordered results."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    runs: List[List[str]] = []
    for _ in range(5):
        res = service.expand(
            seed_evidence_ids=["ev-seed"],
            policy=TraversalPolicy(max_hops=2),
        )
        runs.append([n.node_id for n in res.expanded_nodes])

    # All 5 runs must be exactly identical in order
    for r in runs[1:]:
        assert r == runs[0]


# =====================================================================
# 12. Path explanations present
# =====================================================================
def test_path_explanations_present() -> None:
    """Verify every discovered node has an explicit transition path explanation."""
    graph = _build_synthetic_test_graph()
    service = GraphExpansionService(graph)

    res = service.expand(
        seed_evidence_ids=["ev-seed"],
        policy=TraversalPolicy(max_hops=2),
    )

    assert len(res.path_explanations) == len(res.expanded_nodes)
    for path in res.path_explanations:
        assert "evidence:ev-seed" in path
        assert "->" in path or "<-" in path


# =====================================================================
# 13. Tier 2 excluded by default
# =====================================================================
def test_tier_2_excluded_by_default() -> None:
    """Verify Tier 2 STRONG edges are blocked under default Tier 1 baseline."""
    graph = _build_synthetic_test_graph()

    # Add a STRONG edge
    strong_node = CanonicalEntityNode(
        node_id="entity:domain:strong.org",
        canonical_entity_id="domain:strong.org",
        entity_type="domain",
        canonical_value="strong.org",
        display_name="strong.org",
        resolution_strength="STRONG",
    )
    graph.nodes[strong_node.node_id] = strong_node
    strong_edge = KGEdge(
        edge_id="edge-strong",
        source_id="entity:attack_technique:T1552",
        target_id=strong_node.node_id,
        relation_type=RelationType.CORRELATED_WITH,
        confidence_tier=EdgeConfidenceTier.STRONG,
        confidence=0.9,
        graph_scope=GraphScope.REFERENCE,
        provenance=_make_prov(is_det=False),
    )
    graph.edges[strong_edge.edge_id] = strong_edge
    graph.outgoing["entity:attack_technique:T1552"].append(strong_edge)

    service = GraphExpansionService(graph)
    res = service.expand(
        seed_node_ids=["entity:attack_technique:T1552"],
        policy=TraversalPolicy(max_hops=1),
    )

    assert strong_node.node_id not in {n.node_id for n in res.expanded_nodes}
    assert res.blocked_stats["blocked_tier"] > 0


# =====================================================================
# 14. Candidate tier prohibited in runtime graph
# =====================================================================
def test_candidate_tier_prohibited() -> None:
    """Verify candidate tier edges cannot even be instantiated in runtime graph schema."""
    with pytest.raises(ValueError, match="Candidate tier edges are strictly quarantined"):
        KGEdge(
            edge_id="edge-candidate",
            source_id="node-a",
            target_id="node-b",
            relation_type=RelationType.USES,
            confidence_tier=EdgeConfidenceTier.CANDIDATE,
            confidence=0.5,
            graph_scope=GraphScope.OPERATIONAL,
            provenance=_make_prov(),
        )


# =====================================================================
# 15. Duplicate logical assertion provenance preserved
# =====================================================================
def test_duplicate_logical_assertion_provenance_preserved() -> None:
    """Verify two independent assertions for the same logical edge produce 2 support records."""
    edge = KGEdge(
        edge_id="edge-log-01",
        source_id="node-a",
        target_id="node-b",
        relation_type=RelationType.USES,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_prov(loader="LoaderA", source_file="file_a.json", source_rec="rec-1"),
    )

    assert len(edge.support_provenance) == 1

    # Second assertion from a different loader
    prov_b = _make_prov(loader="LoaderB", source_file="file_b.json", source_rec="rec-2")
    edge.add_support_assertion(prov_b)

    assert len(edge.support_provenance) == 2
    loaders = {p.loader_module for p in edge.support_provenance}
    assert loaders == {"LoaderA", "LoaderB"}
