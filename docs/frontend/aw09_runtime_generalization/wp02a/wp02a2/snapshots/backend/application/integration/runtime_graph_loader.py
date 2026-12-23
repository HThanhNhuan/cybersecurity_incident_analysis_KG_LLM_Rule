"""Runtime Knowledge Graph Loader for Phase APP-3.6A.

Reconstructs the physically isolated RuntimeKnowledgeGraph from frozen artifacts
and returns an operational GraphExpansionService.

Invariants:
- Reconstructs frozen graph from outputs/kg_v1_runtime/:
  * runtime_nodes.jsonl
  * runtime_edges.jsonl
  * runtime_manifest.json
- Strictly fail-closed: raises explicit error if mandatory artifacts are missing.
- Evaluation Isolation:
  * Zero EVALUATION_ONLY edges allowed (asserted defensively).
  * EvaluationLabelStore is NEVER loaded or imported.
  * Quarantined evaluation label directories (outputs/kg_eval_labels/) are ignored.
- Preserves exact node IDs, edge IDs, and provenance assertions.
- Uses existing GraphExpansionService.
- Thread-safe singleton caching to prevent re-parsing thousands of graph records per request.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from threading import RLock
from typing import Any, Dict, List, Optional

from backend.graph.expansion.graph_expansion_service import GraphExpansionService
from backend.graph.graph_schema import (
    AnalyticNode,
    BaseGraphNode,
    CanonicalEntityNode,
    DetectionStrategyNode,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    TelemetrySourceNode,
)
from backend.graph.knowledge_graph_builder import RuntimeKnowledgeGraph


NODE_CLASS_MAP = {
    NodeType.EVIDENCE.value: EvidenceNode,
    NodeType.CANONICAL_ENTITY.value: CanonicalEntityNode,
    NodeType.TELEMETRY_SOURCE.value: TelemetrySourceNode,
    NodeType.DETECTION_STRATEGY.value: DetectionStrategyNode,
    NodeType.ANALYTIC.value: AnalyticNode,
}


def _compute_sha256(path: Path) -> str:
    """Compute SHA-256 of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


class RuntimeGraphLoader:
    """Thread-safe runtime loader for RuntimeKnowledgeGraph and GraphExpansionService."""

    _instance_lock: RLock = RLock()
    _cached_graph: Optional[RuntimeKnowledgeGraph] = None
    _cached_expansion_service: Optional[GraphExpansionService] = None
    _cached_repo_root: Optional[Path] = None

    DEFAULT_RUNTIME_DIR_REL = "outputs/kg_v1_runtime"
    NODES_FILENAME = "runtime_nodes.jsonl"
    EDGES_FILENAME = "runtime_edges.jsonl"
    MANIFEST_FILENAME = "runtime_manifest.json"

    @classmethod
    def resolve_repo_root(cls, repo_root: Optional[Path] = None) -> Path:
        """Resolve repository root path."""
        if repo_root is not None:
            return Path(repo_root).resolve()
        return Path(__file__).resolve().parent.parent.parent.parent

    @classmethod
    def load_runtime_graph(
        cls,
        repo_root: Optional[Path] = None,
        force_reload: bool = False,
        verify_manifest_hashes: bool = True,
    ) -> RuntimeKnowledgeGraph:
        """Reconstruct and return the frozen RuntimeKnowledgeGraph.

        Args:
            repo_root: Repository root path.
            force_reload: Whether to bypass in-memory singleton cache.
            verify_manifest_hashes: Whether to verify SHA-256 checksums against manifest.

        Returns:
            Validated RuntimeKnowledgeGraph instance.

        Raises:
            FileNotFoundError: If runtime graph artifacts are missing.
            RuntimeError: If artifact integrity verification fails or evaluation edges present.
        """
        root = cls.resolve_repo_root(repo_root)

        with cls._instance_lock:
            if not force_reload and cls._cached_graph is not None and cls._cached_repo_root == root:
                return cls._cached_graph

            runtime_dir = root / cls.DEFAULT_RUNTIME_DIR_REL
            nodes_file = runtime_dir / cls.NODES_FILENAME
            edges_file = runtime_dir / cls.EDGES_FILENAME
            manifest_file = runtime_dir / cls.MANIFEST_FILENAME

            if not nodes_file.exists():
                raise FileNotFoundError(
                    f"Mandatory runtime graph nodes artifact missing at '{nodes_file}'."
                )
            if not edges_file.exists():
                raise FileNotFoundError(
                    f"Mandatory runtime graph edges artifact missing at '{edges_file}'."
                )

            # Optional manifest integrity check
            if verify_manifest_hashes and manifest_file.exists():
                try:
                    with open(manifest_file, "r", encoding="utf-8") as f:
                        manifest = json.load(f)
                    expected_nodes_hash = manifest.get("nodes_file_hash")
                    expected_edges_hash = manifest.get("edges_file_hash")
                    if expected_nodes_hash:
                        actual_nodes_hash = _compute_sha256(nodes_file)
                        if actual_nodes_hash != expected_nodes_hash:
                            raise RuntimeError(
                                f"Runtime nodes file SHA-256 mismatch: expected {expected_nodes_hash}, got {actual_nodes_hash}"
                            )
                    if expected_edges_hash:
                        actual_edges_hash = _compute_sha256(edges_file)
                        if actual_edges_hash != expected_edges_hash:
                            raise RuntimeError(
                                f"Runtime edges file SHA-256 mismatch: expected {expected_edges_hash}, got {actual_edges_hash}"
                            )
                except (json.JSONDecodeError, KeyError) as e:
                    raise RuntimeError(f"Corrupt runtime graph manifest at '{manifest_file}': {e}") from e

            # 1. Parse and validate runtime nodes
            nodes: Dict[str, BaseGraphNode] = {}
            evidence_by_id: Dict[str, EvidenceNode] = {}
            canonical_entity_lookup: Dict[str, CanonicalEntityNode] = {}

            with open(nodes_file, "r", encoding="utf-8") as f:
                for line_idx, line in enumerate(f, start=1):
                    line_str = line.strip()
                    if not line_str:
                        continue
                    try:
                        data = json.loads(line_str)
                        ntype = data.get("node_type")
                        cls_model = NODE_CLASS_MAP.get(ntype)
                        if cls_model is None:
                            # Strict check: benchmark scenarios are forbidden in runtime graph
                            if ntype == NodeType.BENCHMARK_SCENARIO.value:
                                raise RuntimeError(
                                    f"Physical isolation violated: BenchmarkScenarioNode found in runtime graph at line {line_idx}."
                                )
                            node = BaseGraphNode.model_validate(data)
                        else:
                            node = cls_model.model_validate(data)

                        nodes[node.node_id] = node
                        if isinstance(node, EvidenceNode):
                            evidence_by_id[node.evidence_id] = node
                        elif isinstance(node, CanonicalEntityNode):
                            canonical_entity_lookup[node.canonical_entity_id] = node
                    except Exception as exc:
                        raise RuntimeError(
                            f"Failed to parse runtime node at line {line_idx} of '{nodes_file}': {exc}"
                        ) from exc

            # 2. Parse and validate runtime edges
            edges: Dict[str, KGEdge] = {}
            outgoing: Dict[str, List[KGEdge]] = {}
            incoming: Dict[str, List[KGEdge]] = {}

            with open(edges_file, "r", encoding="utf-8") as f:
                for line_idx, line in enumerate(f, start=1):
                    line_str = line.strip()
                    if not line_str:
                        continue
                    try:
                        data = json.loads(line_str)
                        edge = KGEdge.model_validate(data)

                        # Defensive check: strictly zero EVALUATION_ONLY edges
                        if edge.graph_scope == GraphScope.EVALUATION_ONLY:
                            raise RuntimeError(
                                f"Physical isolation violated: EVALUATION_ONLY edge '{edge.edge_id}' found at line {line_idx}."
                            )

                        edges[edge.edge_id] = edge
                        outgoing.setdefault(edge.source_id, []).append(edge)
                        incoming.setdefault(edge.target_id, []).append(edge)
                    except Exception as exc:
                        raise RuntimeError(
                            f"Failed to parse runtime edge at line {line_idx} of '{edges_file}': {exc}"
                        ) from exc

            # 3. Instantiate RuntimeKnowledgeGraph (invokes its __post_init__ verification)
            stats = {
                "total_runtime_nodes": len(nodes),
                "total_runtime_edges": len(edges),
                "operational_edges": len([e for e in edges.values() if e.graph_scope == GraphScope.OPERATIONAL]),
                "reference_edges": len([e for e in edges.values() if e.graph_scope == GraphScope.REFERENCE]),
                "evaluation_only_edges": 0,
            }

            rt_graph = RuntimeKnowledgeGraph(
                nodes=nodes,
                edges=edges,
                outgoing=outgoing,
                incoming=incoming,
                evidence_by_id=evidence_by_id,
                canonical_entity_lookup=canonical_entity_lookup,
                stats=stats,
            )

            cls._cached_graph = rt_graph
            cls._cached_expansion_service = GraphExpansionService(graph=rt_graph)
            cls._cached_repo_root = root
            return rt_graph

    @classmethod
    def load_graph_service(
        cls,
        repo_root: Optional[Path] = None,
        force_reload: bool = False,
    ) -> GraphExpansionService:
        """Load and return an operational GraphExpansionService backed by the RuntimeKnowledgeGraph."""
        root = cls.resolve_repo_root(repo_root)

        with cls._instance_lock:
            if not force_reload and cls._cached_expansion_service is not None and cls._cached_repo_root == root:
                return cls._cached_expansion_service

            cls.load_runtime_graph(repo_root=root, force_reload=force_reload)
            assert cls._cached_expansion_service is not None
            return cls._cached_expansion_service

    @classmethod
    def reset_cache(cls) -> None:
        """Clear the in-memory singleton cache."""
        with cls._instance_lock:
            cls._cached_graph = None
            cls._cached_expansion_service = None
            cls._cached_repo_root = None
