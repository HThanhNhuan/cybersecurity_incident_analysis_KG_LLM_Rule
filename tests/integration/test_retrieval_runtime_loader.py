"""Integration tests for RetrievalRuntimeLoader."""

from __future__ import annotations

from pathlib import Path
import pytest

from backend.application.integration.retrieval_runtime_loader import RetrievalRuntimeLoader
from backend.services.hybrid_retrieval_service import HybridRetrievalService


def test_retrieval_runtime_loader_loads_and_executes_hybrid_retrieval():
    """Verify that RetrievalRuntimeLoader loads authentic artifacts and executes RRF."""
    retriever = RetrievalRuntimeLoader.load_retrieval_service()
    assert isinstance(retriever, HybridRetrievalService)
    assert retriever.exact_retriever is not None
    assert retriever.bm25_retriever is not None
    assert retriever.dense_retriever is not None

    # Verify that dense retriever is using cached embeddings
    assert retriever.dense_retriever.doc_embeddings is not None
    assert len(retriever.dense_retriever.doc_embeddings) > 0

    # Execute a controlled query
    results, trace = retriever.retrieve(
        query_text="powershell encoded command execution",
        attack_ids=["T1059.001"],
        top_k=10,
    )

    assert len(results) > 0
    top_result = results[0]
    assert hasattr(top_result, "evidence_id")
    assert top_result.evidence_id != ""
    assert top_result.retrieval_method in ("exact_match", "bm25", "dense", "hybrid_rrf")

    # Verify no evaluation labels are present in the evidence catalog
    for r in retriever.exact_retriever.evidence_records:
        assert getattr(r, "ground_truth_label", None) is None
        assert "evaluation_label" not in getattr(r, "metadata", {})


def test_retrieval_runtime_loader_reuses_in_memory_instance():
    """Verify singleton caching prevents reloading dense embeddings on repeated calls."""
    svc1 = RetrievalRuntimeLoader.load_retrieval_service()
    svc2 = RetrievalRuntimeLoader.load_retrieval_service()
    assert svc1 is svc2


def test_retrieval_runtime_loader_fails_closed_on_missing_artifact(tmp_path: Path):
    """Verify fail-closed behavior when mandatory retrieval artifacts are missing."""
    empty_dir = tmp_path / "empty_repo"
    empty_dir.mkdir()

    with pytest.raises(FileNotFoundError, match="Mandatory evidence catalog cache missing"):
        RetrievalRuntimeLoader.load_retrieval_service(repo_root=empty_dir, force_reload=True)

