"""Unit and Integration Tests for KnowledgeGraphBuilder (Phase KG-3).

Tests graph assembly, deduplication, parallel assertion provenance merging,
strict validation, and real local dataset ingestion without benchmark holdout contamination.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import pytest

from backend.graph.graph_schema import (
    BaseGraphNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
    generate_deterministic_edge_id,
    generate_scoped_edge_id,
)
from backend.graph.knowledge_graph_builder import (
    BuiltKnowledgeGraph,
    KnowledgeGraphBuilder,
)


def _make_prov(
    loader: str = "TestLoader",
    source_file: str = "test.json",
    source_rec: str = "rec-01",
) -> EdgeProvenance:
    return EdgeProvenance(
        source_file=source_file,
        source_path=f"data/{source_file}",
        source_collection="test_collection",
        source_record_id=source_rec,
        loader_module=loader,
        extracted_at="2026-10-09T00:00:00Z",
        is_deterministic=True,
    )


# =====================================================================
# 1. Parallel Assertion Provenance Safety
# =====================================================================
def test_parallel_assertion_support_provenance() -> None:
    """Verify that two independent assertions for the same logical relation
    produce one logical edge with two sorted support records."""
    src = "evidence:ev-01"
    tgt = "entity:attack_technique:T1552"
    rel = RelationType.EVIDENCE_REFERS_TO
    eid = generate_deterministic_edge_id(src, rel, tgt)

    prov_a = _make_prov(loader="LoaderA", source_file="source_a.json", source_rec="rec-1")
    edge = KGEdge(
        edge_id=eid,
        source_id=src,
        target_id=tgt,
        relation_type=rel,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov_a,
    )

    assert len(edge.support_provenance) == 1
    assert edge.support_provenance[0].loader_module == "LoaderA"

    # Second assertion for identical logical relation
    prov_b = _make_prov(loader="LoaderB", source_file="source_b.json", source_rec="rec-2")
    edge.add_support_assertion(prov_b)

    assert len(edge.support_provenance) == 2
    loader_modules = [p.loader_module for p in edge.support_provenance]
    assert loader_modules == ["LoaderA", "LoaderB"]
    assert edge.provenance == prov_a  # primary remains backward-compatible


# =====================================================================
# 2. Builder Graph Structure and Index Integrity
# =====================================================================
def test_built_graph_indexing() -> None:
    """Verify adjacency and lookup index accessors on BuiltKnowledgeGraph."""
    ev = EvidenceNode(
        node_id="evidence:ev-01",
        evidence_id="ev-01",
        evidence_role="observation",
        evidence_type="threat_intel",
        raw_value="val",
        normalized_value="val",
    )
    edge = KGEdge(
        edge_id=generate_deterministic_edge_id(ev.node_id, RelationType.RELATED_TO_SCENARIO, "scenario:s1"),
        source_id=ev.node_id,
        target_id="scenario:s1",
        relation_type=RelationType.RELATED_TO_SCENARIO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_prov(),
    )

    graph = BuiltKnowledgeGraph(
        nodes={ev.node_id: ev},
        edges={edge.edge_id: edge},
        outgoing={ev.node_id: [edge]},
        incoming={"scenario:s1": [edge]},
        node_by_id={ev.node_id: ev},
        evidence_by_id={"ev-01": ev},
    )

    assert graph.get_node(ev.node_id) == ev
    assert graph.get_outgoing(ev.node_id) == [edge]
    assert graph.get_incoming("scenario:s1") == [edge]
    assert graph.get_nodes_by_type(NodeType.EVIDENCE) == [ev]


# =====================================================================
# 3. Deterministic Serialization & Manifest
# =====================================================================
def test_builder_serialization(tmp_path: Path) -> None:
    """Verify serialization writes nodes.jsonl, edges.jsonl, and valid manifest."""
    ev = EvidenceNode(
        node_id="evidence:ev-01",
        evidence_id="ev-01",
        evidence_role="observation",
        evidence_type="threat_intel",
        raw_value="val",
        normalized_value="val",
    )
    edge = KGEdge(
        edge_id=generate_deterministic_edge_id(ev.node_id, RelationType.RELATED_TO_SCENARIO, "scenario:s1"),
        source_id=ev.node_id,
        target_id="scenario:s1",
        relation_type=RelationType.RELATED_TO_SCENARIO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_prov(),
    )

    graph = BuiltKnowledgeGraph(
        nodes={ev.node_id: ev},
        edges={edge.edge_id: edge},
        outgoing={ev.node_id: [edge]},
        incoming={"scenario:s1": [edge]},
        stats={"test_stat": 42},
    )

    out_dir = tmp_path / "kg_output"
    manifest = graph.serialize(out_dir)

    assert manifest["total_nodes"] == 1
    assert manifest["total_edges"] == 1
    assert (out_dir / "kg_v1_nodes.jsonl").exists()
    assert (out_dir / "kg_v1_edges.jsonl").exists()
    assert (out_dir / "kg_v1_manifest.json").exists()

    with open(out_dir / "kg_v1_manifest.json", "r", encoding="utf-8") as f:
        loaded_manifest = json.load(f)
    assert loaded_manifest["nodes_file_hash"] != ""
    assert loaded_manifest["edges_file_hash"] != ""


# =====================================================================
# 4. Scoped Edge Collision Prevention & Reproducibility Tests
# =====================================================================
def test_scoped_edge_collision_prevention() -> None:
    """Verify edges with same endpoints/relation but distinct scopes receive distinct IDs and survive merge."""
    ev = EvidenceNode(
        node_id="evidence:ev-dup-01",
        evidence_id="ev-dup-01",
        evidence_role="observation",
        evidence_type="threat_intel",
        raw_value="val",
        normalized_value="val",
    )
    ent_node_id = "entity:attack_technique:T1552"
    rel = RelationType.EVIDENCE_REFERS_TO

    edge_op_id = generate_scoped_edge_id(ev.node_id, rel, ent_node_id, GraphScope.OPERATIONAL)
    edge_eval_id = generate_scoped_edge_id(ev.node_id, rel, ent_node_id, GraphScope.EVALUATION_ONLY)

    assert edge_op_id != edge_eval_id, "Scoped edge IDs must be distinct across different scopes"

    edge_op = KGEdge(
        edge_id=edge_op_id,
        source_id=ev.node_id,
        target_id=ent_node_id,
        relation_type=rel,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=_make_prov(loader="OperationalLoader", source_file="op.json"),
    )
    edge_eval = KGEdge(
        edge_id=edge_eval_id,
        source_id=ev.node_id,
        target_id=ent_node_id,
        relation_type=rel,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        confidence=1.0,
        graph_scope=GraphScope.EVALUATION_ONLY,
        provenance=_make_prov(loader="EvaluationLoader", source_file="eval.json"),
    )

    assert edge_op.is_traversable is True
    assert edge_eval.is_traversable is False

    edges_by_key = {}
    for edge in [edge_op, edge_eval]:
        key = (edge.source_id, edge.relation_type.value, edge.target_id, edge.graph_scope.value)
        edges_by_key[key] = edge

    final_edges = {e.edge_id: e for e in edges_by_key.values()}
    assert len(final_edges) == 2, "Both scoped edges must survive deduplication merge without collision"
    assert edge_op_id in final_edges
    assert edge_eval_id in final_edges
    assert final_edges[edge_op_id].graph_scope == GraphScope.OPERATIONAL
    assert final_edges[edge_eval_id].graph_scope == GraphScope.EVALUATION_ONLY


def test_serialization_reproducibility_across_timestamps(tmp_path: Path) -> None:
    """Verify serialization produces identical file hashes despite differing extracted_at timestamps."""
    ev = EvidenceNode(
        node_id="evidence:ev-01",
        evidence_id="ev-01",
        evidence_role="observation",
        evidence_type="threat_intel",
        raw_value="val",
        normalized_value="val",
    )

    prov1 = EdgeProvenance(
        source_file="source.json",
        source_path="data/source.json",
        source_collection="test",
        source_record_id="rec-01",
        loader_module="Loader1",
        extracted_at="2026-01-01T12:00:00Z",
        is_deterministic=True,
    )
    edge1 = KGEdge(
        edge_id=generate_scoped_edge_id(ev.node_id, RelationType.RELATED_TO_SCENARIO, "scenario:s1", GraphScope.OPERATIONAL),
        source_id=ev.node_id,
        target_id="scenario:s1",
        relation_type=RelationType.RELATED_TO_SCENARIO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov1,
    )

    prov2 = EdgeProvenance(
        source_file="source.json",
        source_path="data/source.json",
        source_collection="test",
        source_record_id="rec-01",
        loader_module="Loader1",
        extracted_at="2026-10-09T23:59:59Z",  # Different timestamp
        is_deterministic=True,
    )
    edge2 = KGEdge(
        edge_id=generate_scoped_edge_id(ev.node_id, RelationType.RELATED_TO_SCENARIO, "scenario:s1", GraphScope.OPERATIONAL),
        source_id=ev.node_id,
        target_id="scenario:s1",
        relation_type=RelationType.RELATED_TO_SCENARIO,
        confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
        graph_scope=GraphScope.OPERATIONAL,
        provenance=prov2,
    )

    graph1 = BuiltKnowledgeGraph(nodes={ev.node_id: ev}, edges={edge1.edge_id: edge1})
    graph2 = BuiltKnowledgeGraph(nodes={ev.node_id: ev}, edges={edge2.edge_id: edge2})

    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"

    manifest1 = graph1.serialize(out1)
    manifest2 = graph2.serialize(out2)

    assert manifest1["nodes_file_hash"] == manifest2["nodes_file_hash"]
    assert manifest1["edges_file_hash"] == manifest2["edges_file_hash"]

    # Raw content of kg_v1_edges.jsonl must be byte-for-byte identical
    edges_content1 = (out1 / "kg_v1_edges.jsonl").read_bytes()
    edges_content2 = (out2 / "kg_v1_edges.jsonl").read_bytes()
    assert edges_content1 == edges_content2


# =====================================================================
# 5. Real Disk Ingestion Integration Test
# =====================================================================
def test_real_disk_knowledge_graph_builder() -> None:
    """Integration test: build Knowledge Graph v1 against local repository datasets.

    Computes counts dynamically from disk without hardcoding truths.
    """
    builder = KnowledgeGraphBuilder()
    graph = builder.build()

    # Integrity assertions
    assert graph.validation_report is not None
    assert graph.validation_report.valid is True
    assert len(graph.validation_report.errors) == 0

    stats = graph.stats
    assert stats["total_nodes"] > 0
    assert stats["total_edges"] > 0
    assert stats["evaluation_only_edge_count"] > 0
    assert stats["operational_and_reference_edge_count"] > 0

    # Ensure evaluation-only edges exist for CTI-REALM benchmark ground-truth
    eval_edges = [e for e in graph.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY]
    assert len(eval_edges) == stats["evaluation_only_edge_count"]
    for e in eval_edges:
        assert e.is_traversable is False

    # Ensure all nodes have zero dangling endpoints in edges
    for e in graph.edges.values():
        assert e.source_id in graph.nodes
        assert e.target_id in graph.nodes

    # Print / record breakdown for evaluation logs
    print(
        f"\nKnowledgeGraphBuilder Real Disk Summary:\n"
        f"  Total Nodes: {stats['total_nodes']}\n"
        f"  Total Edges: {stats['total_edges']}\n"
        f"  Operational + Reference Edges: {stats['operational_and_reference_edge_count']}\n"
        f"  Evaluation-Only Edges: {stats['evaluation_only_edge_count']}\n"
        f"  Nodes by Type: {stats['counts_by_node_type']}\n"
        f"  Edges by Relation: {stats['counts_by_relation']}\n"
        f"  Edges by Scope: {stats['counts_by_graph_scope']}\n"
        f"  Duplicate Merges: {stats['duplicate_merges_count']}\n"
        f"  Unresolved References: {stats['unresolved_references_count']}\n"
        f"  Validation Report Valid: {stats['validation_report_valid']}\n"
    )
