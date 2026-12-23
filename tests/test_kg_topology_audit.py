"""Unit and integration tests for Phase KG-3.3 Knowledge Graph Topology Audit."""

from collections import Counter
import networkx as nx
import pytest

from backend.graph.graph_schema import CanonicalEntityNode, GraphScope, NodeType, RelationType
from backend.graph.knowledge_graph_builder import (
    EvaluationLabelStore,
    KnowledgeGraphBuilder,
    RuntimeKnowledgeGraph,
)


@pytest.fixture(scope="module")
def runtime_graph_and_store():
    builder = KnowledgeGraphBuilder()
    return builder.build_runtime_and_evaluation()


def test_runtime_node_type_counts(runtime_graph_and_store):
    rt_graph, _ = runtime_graph_and_store
    assert len(rt_graph.nodes) == 15418

    counts = Counter(n.node_type for n in rt_graph.nodes.values())
    assert counts[NodeType.EVIDENCE] == 11539
    assert counts[NodeType.ANALYTIC] == 1758
    assert counts[NodeType.CANONICAL_ENTITY] == 1412
    assert counts[NodeType.DETECTION_STRATEGY] == 699
    assert counts[NodeType.TELEMETRY_SOURCE] == 10
    assert sum(counts.values()) == 15418


def test_canonical_entity_type_breakdown(runtime_graph_and_store):
    rt_graph, _ = runtime_graph_and_store
    ces = [n for n in rt_graph.nodes.values() if isinstance(n, CanonicalEntityNode)]
    assert len(ces) == 1412

    type_counts = Counter(n.entity_type for n in ces)
    assert type_counts["sha256"] == 293
    assert type_counts["md5"] == 292
    assert type_counts["sha1"] == 292
    assert type_counts["attack_technique"] == 200
    assert type_counts["url"] == 119
    assert type_counts["threat_actor"] == 103
    assert type_counts["ipv4"] == 64
    assert type_counts["domain"] == 23
    assert type_counts["tool"] == 11
    assert type_counts["malware"] == 8
    assert type_counts["attack_tactic"] == 6
    assert type_counts["cve"] == 1


def test_runtime_edge_relation_counts(runtime_graph_and_store):
    rt_graph, _ = runtime_graph_and_store
    assert len(rt_graph.edges) == 6640

    rel_counts = Counter(e.relation_type for e in rt_graph.edges.values())
    assert rel_counts[RelationType.EVIDENCE_REFERS_TO] == 3304
    assert rel_counts[RelationType.HAS_ANALYTIC] == 1758
    assert rel_counts[RelationType.USES] == 1216
    assert rel_counts[RelationType.BELONGS_TO] == 177
    assert rel_counts[RelationType.DETECTS] == 140
    assert rel_counts[RelationType.SUBTECHNIQUE_OF] == 45
    assert sum(rel_counts.values()) == 6640


def test_runtime_edge_scope_counts(runtime_graph_and_store):
    rt_graph, eval_store = runtime_graph_and_store
    scope_counts = Counter(e.graph_scope for e in rt_graph.edges.values())
    assert scope_counts[GraphScope.OPERATIONAL] == 2841
    assert scope_counts[GraphScope.REFERENCE] == 3799
    assert scope_counts[GraphScope.EVALUATION_ONLY] == 0

    assert len(eval_store.scenario_nodes) == 50
    assert len(eval_store.evaluation_edges) == 678


def test_isolated_node_counts(runtime_graph_and_store):
    rt_graph, _ = runtime_graph_and_store
    in_deg = {nid: len(rt_graph.incoming.get(nid, [])) for nid in rt_graph.nodes}
    out_deg = {nid: len(rt_graph.outgoing.get(nid, [])) for nid in rt_graph.nodes}
    tot_deg = {nid: in_deg[nid] + out_deg[nid] for nid in rt_graph.nodes}

    isolated = [nid for nid in rt_graph.nodes if tot_deg[nid] == 0]
    assert len(isolated) == 8245

    iso_by_type = Counter(rt_graph.nodes[nid].node_type for nid in isolated)
    assert iso_by_type[NodeType.EVIDENCE] == 8235
    assert iso_by_type[NodeType.TELEMETRY_SOURCE] == 10
    assert iso_by_type[NodeType.CANONICAL_ENTITY] == 0
    assert iso_by_type[NodeType.ANALYTIC] == 0
    assert iso_by_type[NodeType.DETECTION_STRATEGY] == 0


def test_degree_extremes_and_averages(runtime_graph_and_store):
    rt_graph, _ = runtime_graph_and_store
    in_deg = {nid: len(rt_graph.incoming.get(nid, [])) for nid in rt_graph.nodes}
    out_deg = {nid: len(rt_graph.outgoing.get(nid, [])) for nid in rt_graph.nodes}
    tot_deg = {nid: in_deg[nid] + out_deg[nid] for nid in rt_graph.nodes}

    assert max(in_deg.values()) == 91
    assert max(in_deg, key=in_deg.get) == "entity:attack_technique:T1105"
    assert max(out_deg.values()) == 27
    assert max(out_deg, key=out_deg.get) == "entity:threat_actor:G0032"
    assert max(tot_deg.values()) == 91

    zero_in = sum(1 for d in in_deg.values() if d == 0)
    zero_out = sum(1 for d in out_deg.values() if d == 0)
    assert zero_in == 12248
    assert zero_out == 11144


def test_weakly_connected_components(runtime_graph_and_store):
    rt_graph, _ = runtime_graph_and_store
    G = nx.DiGraph()
    G.add_nodes_from(rt_graph.nodes.keys())
    for e in rt_graph.edges.values():
        G.add_edge(e.source_id, e.target_id)

    wccs = list(nx.weakly_connected_components(G))
    assert len(wccs) == 9909

    sizes = sorted([len(c) for c in wccs], reverse=True)
    assert sizes[0] == 1663
    singletons = sum(1 for s in sizes if s == 1)
    assert singletons == 8245

