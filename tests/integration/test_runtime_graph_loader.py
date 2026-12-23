"""Integration tests for RuntimeGraphLoader."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from backend.application.integration.runtime_graph_loader import RuntimeGraphLoader
from backend.graph.expansion.graph_expansion_service import ExpansionResult, GraphExpansionService
from backend.graph.graph_schema import GraphScope
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph


def test_runtime_graph_loader_reconstructs_isolated_graph():
    """Verify that RuntimeGraphLoader reconstructs the isolated RuntimeKnowledgeGraph."""
    rt_graph = RuntimeGraphLoader.load_runtime_graph()
    assert isinstance(rt_graph, RuntimeKnowledgeGraph)

    # Invariants verification
    assert len(rt_graph.nodes) > 1000
    assert len(rt_graph.edges) > 1000

    # Physical Isolation: Zero EVALUATION_ONLY edges
    eval_edges = [e for e in rt_graph.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY]
    assert len(eval_edges) == 0

    # Adjacencies contain zero EVALUATION_ONLY edges
    for nid, elist in rt_graph.outgoing.items():
        for e in elist:
            assert e.graph_scope != GraphScope.EVALUATION_ONLY
    for nid, elist in rt_graph.incoming.items():
        for e in elist:
            assert e.graph_scope != GraphScope.EVALUATION_ONLY


def test_runtime_graph_expansion_service_operates():
    """Verify that GraphExpansionService can execute traversals over loaded runtime graph."""
    exp_service = RuntimeGraphLoader.load_graph_service()
    assert isinstance(exp_service, GraphExpansionService)

    # Pick an evidence node
    sample_eids = list(exp_service.graph.evidence_by_id.keys())[:3]
    assert len(sample_eids) > 0

    res = exp_service.expand(seed_evidence_ids=sample_eids)
    assert isinstance(res, ExpansionResult)
    assert hasattr(res, "discovered_evidence_ids")
    assert hasattr(res, "path_explanations")
    assert hasattr(res, "traversed_edges")


def test_runtime_graph_loader_reuses_in_memory_instance():
    """Verify singleton caching prevents re-parsing thousands of JSONL records."""
    g1 = RuntimeGraphLoader.load_graph_service()
    g2 = RuntimeGraphLoader.load_graph_service()
    assert g1 is g2


def test_runtime_graph_loader_fails_closed_on_missing_dir(tmp_path: Path):
    """Verify fail-closed behavior when runtime graph artifacts are missing."""
    empty_dir = tmp_path / "empty_repo"
    empty_dir.mkdir()

    with pytest.raises(FileNotFoundError, match="Mandatory runtime graph nodes artifact missing"):
        RuntimeGraphLoader.load_runtime_graph(repo_root=empty_dir, force_reload=True)


def test_runtime_graph_loader_fails_closed_on_evaluation_leakage(tmp_path: Path):
    """Verify defensive assertion if an EVALUATION_ONLY edge is maliciously introduced."""
    repo_root = RuntimeGraphLoader.resolve_repo_root()
    runtime_dir = repo_root / "outputs" / "kg_v1_runtime"

    # Create mock corrupted directory in tmp_path
    mock_rt_dir = tmp_path / "outputs" / "kg_v1_runtime"
    mock_rt_dir.mkdir(parents=True)

    # Copy nodes
    nodes_file = runtime_dir / "runtime_nodes.jsonl"
    with open(nodes_file, "r", encoding="utf-8") as f_in, open(mock_rt_dir / "runtime_nodes.jsonl", "w", encoding="utf-8") as f_out:
        for _ in range(10):
            f_out.write(f_in.readline())

    # Read 1 valid edge and inject EVALUATION_ONLY scope
    edges_file = runtime_dir / "runtime_edges.jsonl"
    with open(edges_file, "r", encoding="utf-8") as f_in:
        edge_data = json.loads(f_in.readline())

    edge_data["graph_scope"] = "EVALUATION_ONLY"

    with open(mock_rt_dir / "runtime_edges.jsonl", "w", encoding="utf-8") as f_out:
        f_out.write(json.dumps(edge_data) + "\n")

    with pytest.raises(RuntimeError, match="Physical isolation violated"):
        RuntimeGraphLoader.load_runtime_graph(
            repo_root=tmp_path,
            force_reload=True,
            verify_manifest_hashes=False,
        )

