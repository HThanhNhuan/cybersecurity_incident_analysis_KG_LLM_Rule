"""Knowledge Graph Builder for Knowledge Graph v1 (Phase KG-3).

Combines evidence catalog, CTI-REALM benchmark loader, canonical entity loader,
and MITRE ATT&CK STIX loader into a unified, validated in-memory knowledge graph.

Enforces:
- Deterministic node and edge deduplication
- Parallel provenance support list preservation
- Explicit GraphScope classification (OPERATIONAL, REFERENCE, EVALUATION_ONLY)
- Strict validation via GraphValidator before exposing graph
- Deterministic serialization with SHA-256 manifest

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.graph.graph_schema import (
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
    TelemetrySourceNode,
    build_evidence_node_id,
    generate_deterministic_edge_id,
    generate_scoped_edge_id,
)
from backend.graph.loaders.canonical_entity_loader import (
    DEFAULT_CANONICAL_ENTITIES_PATH,
    CanonicalEntityLoader,
)
from backend.graph.loaders.cti_realm_loader import (
    DEFAULT_ANSWERS_PATH,
    DEFAULT_CATALOG_PATH,
    DEFAULT_SAMPLES_PATH,
    CTIRealmGraphLoader,
)
from backend.graph.loaders.mitre_stix_loader import (
    DEFAULT_STIX_PATH,
    MITREAttackSTIXLoader,
)
from backend.graph.validation.graph_validator import (
    GraphValidationReport,
    GraphValidator,
)


def _compute_canonical_file_sha256(path: Path) -> str:
    """Compute SHA-256 of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _canonical_edge_dict(edge: KGEdge) -> Dict[str, Any]:
    """Produce deterministic edge dictionary for serialization and hashing, excluding volatile timestamps."""
    d = edge.model_dump()
    if "provenance" in d and isinstance(d["provenance"], dict):
        d["provenance"].pop("extracted_at", None)
    if "support_provenance" in d and isinstance(d["support_provenance"], list):
        for sp in d["support_provenance"]:
            if isinstance(sp, dict):
                sp.pop("extracted_at", None)
        d["support_provenance"] = sorted(
            d["support_provenance"],
            key=lambda p: (
                p.get("source_file") or "",
                p.get("source_record_id") or "",
                p.get("source_record_hash") or "",
                p.get("loader_module") or "",
            ),
        )
    return d


@dataclass
class BuiltKnowledgeGraph:
    """Container for validated in-memory Knowledge Graph v1."""

    nodes: Dict[str, BaseGraphNode]
    edges: Dict[str, KGEdge]
    outgoing: Dict[str, List[KGEdge]] = field(default_factory=dict)
    incoming: Dict[str, List[KGEdge]] = field(default_factory=dict)
    node_by_id: Dict[str, BaseGraphNode] = field(default_factory=dict)
    evidence_by_id: Dict[str, EvidenceNode] = field(default_factory=dict)
    canonical_entity_lookup: Dict[str, CanonicalEntityNode] = field(default_factory=dict)
    stats: Dict[str, Any] = field(default_factory=dict)
    validation_report: Optional[GraphValidationReport] = None

    def get_node(self, node_id: str) -> Optional[BaseGraphNode]:
        """Look up node by deterministic node_id."""
        return self.nodes.get(node_id)

    def get_outgoing(self, node_id: str) -> List[KGEdge]:
        """Get outgoing edges from node_id."""
        return self.outgoing.get(node_id, [])

    def get_incoming(self, node_id: str) -> List[KGEdge]:
        """Get incoming edges to node_id."""
        return self.incoming.get(node_id, [])

    def get_nodes_by_type(self, node_type: Union[NodeType, str]) -> List[BaseGraphNode]:
        """Filter graph nodes by node type."""
        nt = node_type.value if hasattr(node_type, "value") else str(node_type)
        return [n for n in self.nodes.values() if n.node_type.value == nt]

    def serialize(self, output_dir: Union[Path, str]) -> Dict[str, Any]:
        """Serialize graph to deterministic JSONL files and write manifest.

        Files:
        - kg_v1_nodes.jsonl (sorted by node_id)
        - kg_v1_edges.jsonl (sorted by edge_id)
        - kg_v1_manifest.json (SHA-256 hashes and build metadata)
        """
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        nodes_file = out_path / "kg_v1_nodes.jsonl"
        edges_file = out_path / "kg_v1_edges.jsonl"
        manifest_file = out_path / "kg_v1_manifest.json"

        # 1. Deterministic sorted nodes
        sorted_nodes = sorted(self.nodes.values(), key=lambda n: n.node_id)
        with open(nodes_file, "w", encoding="utf-8") as f:
            for node in sorted_nodes:
                line = json.dumps(node.model_dump(), sort_keys=True, ensure_ascii=False)
                f.write(line + "\n")

        # 2. Deterministic sorted edges (canonical serialization excluding volatile timestamps)
        sorted_edges = sorted(self.edges.values(), key=lambda e: e.edge_id)
        with open(edges_file, "w", encoding="utf-8") as f:
            for edge in sorted_edges:
                edge_dict = _canonical_edge_dict(edge)
                line = json.dumps(edge_dict, sort_keys=True, ensure_ascii=False)
                f.write(line + "\n")

        # 3. Hashes
        nodes_hash = _compute_canonical_file_sha256(nodes_file)
        edges_hash = _compute_canonical_file_sha256(edges_file)

        manifest = {
            "manifest_version": "1.0",
            "build_timestamp": datetime.now(timezone.utc).isoformat(),
            "total_nodes": len(sorted_nodes),
            "total_edges": len(sorted_edges),
            "nodes_file": nodes_file.name,
            "nodes_file_hash": nodes_hash,
            "edges_file": edges_file.name,
            "edges_file_hash": edges_hash,
            "stats": self.stats,
        }

        with open(manifest_file, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True, ensure_ascii=False)

        return manifest

    def split_runtime_and_evaluation(self) -> Tuple["RuntimeKnowledgeGraph", "EvaluationLabelStore"]:
        """Split broad build graph into physically isolated runtime graph and evaluation label store (Phase KG-3.2)."""
        runtime_nodes: Dict[str, BaseGraphNode] = {}
        eval_scenario_nodes: Dict[str, BaseGraphNode] = {}

        for nid, node in self.nodes.items():
            if isinstance(node, BenchmarkScenarioNode):
                eval_scenario_nodes[nid] = node
            else:
                runtime_nodes[nid] = node

        runtime_edges: Dict[str, KGEdge] = {}
        eval_edges: Dict[str, KGEdge] = {}

        for eid, edge in self.edges.items():
            if edge.graph_scope == GraphScope.EVALUATION_ONLY:
                eval_edges[eid] = edge
            else:
                runtime_edges[eid] = edge

        # Adjacencies for runtime graph contain strictly ZERO evaluation edges
        runtime_outgoing: Dict[str, List[KGEdge]] = {}
        runtime_incoming: Dict[str, List[KGEdge]] = {}
        for edge in runtime_edges.values():
            runtime_outgoing.setdefault(edge.source_id, []).append(edge)
            runtime_incoming.setdefault(edge.target_id, []).append(edge)

        # Adjacencies for evaluation label store
        eval_outgoing: Dict[str, List[KGEdge]] = {}
        eval_incoming: Dict[str, List[KGEdge]] = {}
        for edge in eval_edges.values():
            eval_outgoing.setdefault(edge.source_id, []).append(edge)
            eval_incoming.setdefault(edge.target_id, []).append(edge)

        runtime_ev_by_id = {
            eid: node for eid, node in self.evidence_by_id.items() if f"evidence:{eid}" in runtime_nodes
        }

        runtime_graph = RuntimeKnowledgeGraph(
            nodes=runtime_nodes,
            edges=runtime_edges,
            outgoing=runtime_outgoing,
            incoming=runtime_incoming,
            evidence_by_id=runtime_ev_by_id,
            canonical_entity_lookup=dict(self.canonical_entity_lookup),
            stats={
                "total_runtime_nodes": len(runtime_nodes),
                "total_runtime_edges": len(runtime_edges),
                "operational_edges": len([e for e in runtime_edges.values() if e.graph_scope == GraphScope.OPERATIONAL]),
                "reference_edges": len([e for e in runtime_edges.values() if e.graph_scope == GraphScope.REFERENCE]),
                "evaluation_only_edges": 0,
                "canonical_resolution_mode": self.stats.get("canonical_resolution_mode", "deterministic"),
            },
        )

        eval_store = EvaluationLabelStore(
            scenario_nodes=eval_scenario_nodes,
            evaluation_edges=eval_edges,
            outgoing=eval_outgoing,
            incoming=eval_incoming,
            metadata={
                "total_scenarios": len(eval_scenario_nodes),
                "total_evaluation_edges": len(eval_edges),
            },
        )

        return runtime_graph, eval_store

    def to_runtime_graph(self) -> "RuntimeKnowledgeGraph":
        """Convenience accessor for physically isolated RuntimeKnowledgeGraph."""
        rt, _ = self.split_runtime_and_evaluation()
        return rt

    def to_evaluation_store(self) -> "EvaluationLabelStore":
        """Convenience accessor for EvaluationLabelStore."""
        _, es = self.split_runtime_and_evaluation()
        return es


@dataclass
class RuntimeKnowledgeGraph:
    """Physically isolated runtime Knowledge Graph (Phase KG-3.2).

    Guarantees:
    - Contains ONLY OPERATIONAL and REFERENCE edges (zero EVALUATION_ONLY edges).
    - Outgoing and incoming adjacencies contain ZERO EVALUATION_ONLY edges.
    - Contains exclusively runtime-required nodes (excludes benchmark scenario nodes).
    - Validated with fail-closed assertions upon instantiation.
    """

    nodes: Dict[str, BaseGraphNode]
    edges: Dict[str, KGEdge]
    outgoing: Dict[str, List[KGEdge]] = field(default_factory=dict)
    incoming: Dict[str, List[KGEdge]] = field(default_factory=dict)
    evidence_by_id: Dict[str, EvidenceNode] = field(default_factory=dict)
    canonical_entity_lookup: Dict[str, CanonicalEntityNode] = field(default_factory=dict)
    stats: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Enforce strict fail-closed physical isolation invariants."""
        eval_edges = [e for e in self.edges.values() if e.graph_scope == GraphScope.EVALUATION_ONLY]
        if eval_edges:
            raise ValueError(
                f"Physical isolation violated: RuntimeKnowledgeGraph contains {len(eval_edges)} "
                f"EVALUATION_ONLY edges. Evaluation labels must reside in EvaluationLabelStore."
            )
        for nid, elist in self.outgoing.items():
            for e in elist:
                if e.graph_scope == GraphScope.EVALUATION_ONLY:
                    raise ValueError(
                        f"Physical isolation violated: Outgoing adjacency for node '{nid}' "
                        f"contains EVALUATION_ONLY edge '{e.edge_id}'"
                    )
        for nid, elist in self.incoming.items():
            for e in elist:
                if e.graph_scope == GraphScope.EVALUATION_ONLY:
                    raise ValueError(
                        f"Physical isolation violated: Incoming adjacency for node '{nid}' "
                        f"contains EVALUATION_ONLY edge '{e.edge_id}'"
                    )

    def get_node(self, node_id: str) -> Optional[BaseGraphNode]:
        """Look up node by deterministic node_id."""
        return self.nodes.get(node_id)

    def get_outgoing(self, node_id: str) -> List[KGEdge]:
        """Get outgoing edges from node_id."""
        return self.outgoing.get(node_id, [])

    def get_incoming(self, node_id: str) -> List[KGEdge]:
        """Get incoming edges to node_id."""
        return self.incoming.get(node_id, [])

    def get_nodes_by_type(self, node_type: Union[NodeType, str]) -> List[BaseGraphNode]:
        """Filter graph nodes by node type."""
        nt = node_type.value if hasattr(node_type, "value") else str(node_type)
        return [n for n in self.nodes.values() if n.node_type.value == nt]

    def serialize(self, output_dir: Union[Path, str]) -> Dict[str, Any]:
        """Serialize runtime graph into outputs/kg_v1_runtime/ with deterministic SHA-256 manifest."""
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        nodes_file = out_path / "runtime_nodes.jsonl"
        edges_file = out_path / "runtime_edges.jsonl"
        manifest_file = out_path / "runtime_manifest.json"

        sorted_nodes = sorted(self.nodes.values(), key=lambda n: n.node_id)
        with open(nodes_file, "w", encoding="utf-8") as f:
            for node in sorted_nodes:
                line = json.dumps(node.model_dump(), sort_keys=True, ensure_ascii=False)
                f.write(line + "\n")

        sorted_edges = sorted(self.edges.values(), key=lambda e: e.edge_id)
        with open(edges_file, "w", encoding="utf-8") as f:
            for edge in sorted_edges:
                edge_dict = _canonical_edge_dict(edge)
                line = json.dumps(edge_dict, sort_keys=True, ensure_ascii=False)
                f.write(line + "\n")

        nodes_hash = _compute_canonical_file_sha256(nodes_file)
        edges_hash = _compute_canonical_file_sha256(edges_file)

        manifest = {
            "artifact_version": "kg_v1_runtime",
            "build_timestamp": datetime.now(timezone.utc).isoformat(),
            "total_nodes": len(sorted_nodes),
            "total_edges": len(sorted_edges),
            "operational_edges": len([e for e in sorted_edges if e.graph_scope == GraphScope.OPERATIONAL]),
            "reference_edges": len([e for e in sorted_edges if e.graph_scope == GraphScope.REFERENCE]),
            "evaluation_only_edges": 0,
            "nodes_file": nodes_file.name,
            "nodes_file_hash": nodes_hash,
            "edges_file": edges_file.name,
            "edges_file_hash": edges_hash,
            "stats": self.stats,
        }

        with open(manifest_file, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True, ensure_ascii=False)

        return manifest


@dataclass
class EvaluationLabelStore:
    """Quarantined evaluation ground truth and benchmark relationship store (Phase KG-3.2).

    Contains benchmark scenario nodes, target answers, and all EVALUATION_ONLY edges.
    Accessible exclusively by evaluation scorers; isolated from runtime traversal.
    """

    scenario_nodes: Dict[str, BaseGraphNode] = field(default_factory=dict)
    evaluation_edges: Dict[str, KGEdge] = field(default_factory=dict)
    outgoing: Dict[str, List[KGEdge]] = field(default_factory=dict)
    incoming: Dict[str, List[KGEdge]] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Enforce that only EVALUATION_ONLY edges reside in this store."""
        for e in self.evaluation_edges.values():
            if e.graph_scope != GraphScope.EVALUATION_ONLY:
                raise ValueError(
                    f"EvaluationLabelStore can only contain EVALUATION_ONLY edges, got {e.graph_scope} ({e.edge_id})"
                )

    def get_scenario(self, task_id: str) -> Optional[BaseGraphNode]:
        clean_id = task_id.strip()
        scen_id = f"scenario:{clean_id}"
        return self.scenario_nodes.get(scen_id)

    def get_scenario_target_edges(self, task_id: str) -> List[KGEdge]:
        clean_id = task_id.strip()
        scen_id = f"scenario:{clean_id}"
        return self.outgoing.get(scen_id, [])

    def serialize(self, output_dir: Union[Path, str]) -> Dict[str, Any]:
        """Serialize evaluation labels into outputs/kg_eval_labels/ with deterministic SHA-256 manifest."""
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        labels_file = out_path / "evaluation_labels.jsonl"
        manifest_file = out_path / "evaluation_label_manifest.json"

        sorted_edges = sorted(self.evaluation_edges.values(), key=lambda e: e.edge_id)
        with open(labels_file, "w", encoding="utf-8") as f:
            for edge in sorted_edges:
                edge_dict = _canonical_edge_dict(edge)
                line = json.dumps(edge_dict, sort_keys=True, ensure_ascii=False)
                f.write(line + "\n")

        labels_hash = _compute_canonical_file_sha256(labels_file)

        manifest = {
            "artifact_version": "kg_eval_labels",
            "build_timestamp": datetime.now(timezone.utc).isoformat(),
            "total_scenarios": len(self.scenario_nodes),
            "total_evaluation_labels": len(sorted_edges),
            "labels_file": labels_file.name,
            "labels_file_hash": labels_hash,
            "metadata": self.metadata,
        }

        with open(manifest_file, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, sort_keys=True, ensure_ascii=False)

        return manifest


class KnowledgeGraphBuilder:
    """Builder that orchestrates extraction, deduplication, and invariant validation."""

    def __init__(
        self,
        samples_path: Optional[Union[Path, str]] = None,
        answers_path: Optional[Union[Path, str]] = None,
        catalog_cache_path: Optional[Union[Path, str]] = None,
        canonical_entities_path: Optional[Union[Path, str]] = None,
        stix_path: Optional[Union[Path, str]] = None,
        canonical_include_strong: bool = False,
        mitre_resolution_mode: str = "deterministic",
        load_full_catalog_evidence: bool = True,
        canonical_resolution_mode: str = "deterministic",
        projection_version: str = "v1",
        deterministic_timestamp: Optional[str] = None,
    ) -> None:
        self.samples_path = Path(samples_path) if samples_path else DEFAULT_SAMPLES_PATH
        self.answers_path = Path(answers_path) if answers_path else DEFAULT_ANSWERS_PATH
        self.catalog_cache_path = Path(catalog_cache_path) if catalog_cache_path else DEFAULT_CATALOG_PATH
        self.canonical_entities_path = Path(canonical_entities_path) if canonical_entities_path else DEFAULT_CANONICAL_ENTITIES_PATH
        self.stix_path = Path(stix_path) if stix_path else DEFAULT_STIX_PATH
        self.load_full_catalog_evidence = load_full_catalog_evidence
        if projection_version not in ("v1", "v2"):
            raise ValueError(f"Unsupported projection_version '{projection_version}'. Must be 'v1' or 'v2'.")
        self.projection_version = projection_version
        self.deterministic_timestamp = deterministic_timestamp

        # Canonical resolution mode handling (Phase KG-4B Tier-2 activation)
        if canonical_resolution_mode in ("deterministic_strong", "deterministic_and_strong") or canonical_include_strong:
            self.canonical_resolution_mode = "deterministic_strong"
            self.canonical_include_strong = True
            self.mitre_resolution_mode = "deterministic_strong"
        else:
            self.canonical_resolution_mode = canonical_resolution_mode
            self.canonical_include_strong = canonical_include_strong
            self.mitre_resolution_mode = mitre_resolution_mode

    def build(self) -> BuiltKnowledgeGraph:
        """Construct, validate, and index Knowledge Graph v1."""
        nodes: Dict[str, BaseGraphNode] = {}
        edges_by_key: Dict[Tuple[str, str, str, str], KGEdge] = {}
        evidence_by_id: Dict[str, EvidenceNode] = {}
        canonical_entity_lookup: Dict[str, CanonicalEntityNode] = {}

        duplicate_merge_count = 0
        unresolved_reference_count = 0

        # -------------------------------------------------------------
        # STEP 1: Ingest Evidence from Catalog Cache
        # -------------------------------------------------------------
        if self.load_full_catalog_evidence and self.catalog_cache_path.exists():
            with open(self.catalog_cache_path, "r", encoding="utf-8") as f:
                cat_doc = json.load(f)
            records = cat_doc.get("records", []) if isinstance(cat_doc, dict) else cat_doc
            for r in records:
                ev_id = str(r.get("evidence_id", "")).strip()
                if not ev_id:
                    continue
                ev_node_id = build_evidence_node_id(ev_id)
                ev_node = EvidenceNode(
                    node_id=ev_node_id,
                    evidence_id=ev_id,
                    evidence_role=str(r.get("evidence_role", "observation")).strip(),
                    evidence_type=str(r.get("evidence_type", "unknown")).strip(),
                    raw_value=str(r.get("raw_value", "") or ""),
                    normalized_value=str(r.get("normalized_value", "") or ""),
                    context=str(r.get("context", "") or ""),
                    quality_flags=r.get("quality_flags", []) or [],
                    source=str(r.get("source", "") or ""),
                    provenance=r.get("provenance") if isinstance(r.get("provenance"), dict) else None,
                )
                nodes[ev_node_id] = ev_node
                evidence_by_id[ev_id] = ev_node

        # -------------------------------------------------------------
        # STEP 2: CTI-REALM Benchmark Loader
        # -------------------------------------------------------------
        cti_loader = CTIRealmGraphLoader(
            samples_path=self.samples_path,
            answers_path=self.answers_path,
            catalog_cache_path=self.catalog_cache_path,
        )
        cti_result = cti_loader.load()

        for node in cti_result.nodes:
            if node.node_id not in nodes:
                nodes[node.node_id] = node
            if isinstance(node, EvidenceNode):
                evidence_by_id[node.evidence_id] = node

        for edge in cti_result.edges:
            # Enforce EVALUATION_ONLY scope on all benchmark edges
            edge.graph_scope = GraphScope.EVALUATION_ONLY
            edge.edge_id = generate_scoped_edge_id(
                edge.source_id, edge.relation_type, edge.target_id, edge.graph_scope
            )
            key = (edge.source_id, edge.relation_type.value, edge.target_id, edge.graph_scope.value)
            if key in edges_by_key:
                edges_by_key[key].add_support_assertion(edge.provenance)
                duplicate_merge_count += 1
            else:
                edges_by_key[key] = edge

        # -------------------------------------------------------------
        # STEP 3: Canonical Entity Loader
        # -------------------------------------------------------------
        canonical_loader = CanonicalEntityLoader(
            canonical_entities_path=self.canonical_entities_path,
            evidence_catalog_path=self.catalog_cache_path,
            include_strong=self.canonical_include_strong,
            canonical_resolution_mode=self.canonical_resolution_mode,
        )
        canonical_result = canonical_loader.load()

        isolated_conflicting_identities: List[Dict[str, Any]] = []
        v1_v2_identity_mappings: List[Dict[str, Any]] = []

        for node in canonical_result.nodes:
            if self.projection_version == "v2" and node.node_id == "entity:threat_actor:t1041":
                isolated_conflicting_identities.append({
                    "node_id": node.node_id,
                    "entity_type": getattr(node, "entity_type", None),
                    "canonical_value": getattr(node, "canonical_value", None),
                    "reason": "MISCLASSIFIED_TECHNIQUE_ID_AS_THREAT_ACTOR_IN_V1_CANONICAL",
                    "action": "ISOLATED_FROM_V2_RUNTIME_WITHOUT_MODIFYING_FROZEN_SOURCE",
                })
                continue
            nodes[node.node_id] = node
            if isinstance(node, CanonicalEntityNode):
                canonical_entity_lookup[node.canonical_entity_id] = node
                canonical_entity_lookup[node.node_id] = node

        for edge in canonical_result.edges:
            if self.projection_version == "v2" and (
                edge.source_id == "entity:threat_actor:t1041" or edge.target_id == "entity:threat_actor:t1041"
            ):
                continue
            edge.edge_id = generate_scoped_edge_id(
                edge.source_id, edge.relation_type, edge.target_id, edge.graph_scope
            )
            key = (edge.source_id, edge.relation_type.value, edge.target_id, edge.graph_scope.value)
            if key in edges_by_key:
                edges_by_key[key].add_support_assertion(edge.provenance)
                duplicate_merge_count += 1
            else:
                edges_by_key[key] = edge

        # -------------------------------------------------------------
        # STEP 4: MITRE ATT&CK STIX Loader
        # -------------------------------------------------------------
        stix_loader = MITREAttackSTIXLoader(
            stix_path=self.stix_path,
            canonical_entities_path=self.canonical_entities_path,
            canonical_resolution_mode=self.mitre_resolution_mode,
            projection_version=self.projection_version,
            evidence_records=list(evidence_by_id.values()) if self.projection_version == "v2" else None,
            deterministic_timestamp=self.deterministic_timestamp,
        )
        stix_result = stix_loader.load()

        if self.projection_version == "v2":
            quarantined_map = {q["node_id"]: q for q in stix_result.stats.get("quarantined_v1_identities", [])}
            for q_nid, q_info in quarantined_map.items():
                if q_nid in nodes:
                    q_node = nodes.pop(q_nid)
                    if isinstance(q_node, CanonicalEntityNode):
                        canonical_entity_lookup.pop(q_node.canonical_entity_id, None)
                        canonical_entity_lookup.pop(q_nid, None)
                    isolated_conflicting_identities.append(q_info)
            if quarantined_map:
                edges_by_key = {
                    k: e for k, e in edges_by_key.items()
                    if e.source_id not in quarantined_map and e.target_id not in quarantined_map
                }

        for node in stix_result.nodes:
            if node.node_id not in nodes:
                nodes[node.node_id] = node
                if isinstance(node, CanonicalEntityNode):
                    canonical_entity_lookup[node.canonical_entity_id] = node
                    canonical_entity_lookup[node.node_id] = node
            elif self.projection_version == "v2" and isinstance(node, CanonicalEntityNode):
                v1_v2_identity_mappings.append({
                    "node_id": node.node_id,
                    "v1_origin": "canonical_entities_v1_2.json",
                    "v2_stix_id": (node.metadata or {}).get("stix_id"),
                    "resolution": "PRESERVED_EXISTING_V1_IDENTITY",
                })

        for edge in stix_result.edges:
            edge.graph_scope = GraphScope.REFERENCE
            edge.edge_id = generate_scoped_edge_id(
                edge.source_id, edge.relation_type, edge.target_id, edge.graph_scope
            )
            key = (edge.source_id, edge.relation_type.value, edge.target_id, edge.graph_scope.value)
            if key in edges_by_key:
                edges_by_key[key].add_support_assertion(edge.provenance)
                duplicate_merge_count += 1
            else:
                edges_by_key[key] = edge

        unresolved_reference_count = (
            cti_result.stats.get("skipped_missing_evidence_count", 0)
            + len(canonical_result.stats.get("unresolved_source_evidence_ids", []))
            + stix_result.stats.get("unresolved_reference_count", 0)
        )

        # -------------------------------------------------------------
        # STEP 5: Validate Dangling Endpoints and Build Edge Map
        # -------------------------------------------------------------
        final_edges: Dict[str, KGEdge] = {}
        for edge in edges_by_key.values():
            if edge.source_id not in nodes or edge.target_id not in nodes:
                unresolved_reference_count += 1
                continue
            final_edges[edge.edge_id] = edge

        # -------------------------------------------------------------
        # STEP 6: Run GraphValidator (Strict Verification)
        # -------------------------------------------------------------
        report = GraphValidator.validate(
            nodes=list(nodes.values()),
            edges=list(final_edges.values()),
            allow_self_loops=False,
            raise_on_error=True,
        )

        # -------------------------------------------------------------
        # STEP 7: Build Adjacency Indexes
        # -------------------------------------------------------------
        outgoing: Dict[str, List[KGEdge]] = {nid: [] for nid in nodes}
        incoming: Dict[str, List[KGEdge]] = {nid: [] for nid in nodes}

        for edge in final_edges.values():
            outgoing[edge.source_id].append(edge)
            incoming[edge.target_id].append(edge)

        # Sort adjacency edges deterministically
        for nid in outgoing:
            outgoing[nid].sort(key=lambda e: (e.relation_type.value, e.target_id, e.edge_id))
        for nid in incoming:
            incoming[nid].sort(key=lambda e: (e.relation_type.value, e.source_id, e.edge_id))

        # -------------------------------------------------------------
        # STEP 8: Aggregate Summary Statistics
        # -------------------------------------------------------------
        scope_counts = report.counts_by_graph_scope
        eval_only_count = scope_counts.get(GraphScope.EVALUATION_ONLY.value, 0)
        op_ref_count = (
            scope_counts.get(GraphScope.OPERATIONAL.value, 0)
            + scope_counts.get(GraphScope.REFERENCE.value, 0)
        )

        stats: Dict[str, Any] = {
            "projection_version": self.projection_version,
            "canonical_resolution_mode": self.canonical_resolution_mode,
            "total_nodes": len(nodes),
            "total_edges": len(final_edges),
            "counts_by_node_type": report.counts_by_node_type,
            "counts_by_relation": report.counts_by_relation_type,
            "counts_by_confidence_tier": report.counts_by_confidence_tier,
            "counts_by_graph_scope": scope_counts,
            "operational_and_reference_edge_count": op_ref_count,
            "evaluation_only_edge_count": eval_only_count,
            "duplicate_merges_count": duplicate_merge_count,
            "unresolved_references_count": unresolved_reference_count,
            "isolated_conflicting_identities": isolated_conflicting_identities,
            "v1_v2_identity_mappings_count": len(v1_v2_identity_mappings),
            "stix_loader_stats": stix_result.stats,
            "validation_report_valid": report.valid,
        }

        return BuiltKnowledgeGraph(
            nodes=nodes,
            edges=final_edges,
            outgoing=outgoing,
            incoming=incoming,
            node_by_id=nodes,
            evidence_by_id=evidence_by_id,
            canonical_entity_lookup=canonical_entity_lookup,
            stats=stats,
            validation_report=report,
        )

    def _isolate_v2_runtime_graph(
        self,
        rt: RuntimeKnowledgeGraph,
        *,
        built_stats: Optional[Dict[str, Any]] = None,
    ) -> RuntimeKnowledgeGraph:
        """Apply physical runtime isolation, canonical metadata sanitization, and post-filter stats recomputation."""
        from collections import Counter
        from backend.services.hybrid_retrieval_service import is_prohibited_runtime_evidence

        bgt_nids: Set[str] = set()
        prohibited_ev_ids: Set[str] = set()
        for nid, node in rt.nodes.items():
            if isinstance(node, EvidenceNode) and is_prohibited_runtime_evidence(node):
                bgt_nids.add(nid)
                prohibited_ev_ids.add(node.evidence_id)

        clean_nodes: Dict[str, BaseGraphNode] = {}
        clean_ev_by_id: Dict[str, EvidenceNode] = {}
        clean_canon: Dict[str, CanonicalEntityNode] = {}
        sanitized_canonical_count = 0

        for nid, node in rt.nodes.items():
            if nid in bgt_nids:
                continue
            if isinstance(node, CanonicalEntityNode):
                changed = False
                meta = dict(getattr(node, "metadata", None) or {})
                raw_sids = meta.get("source_evidence_ids")
                if isinstance(raw_sids, list):
                    clean_sids = [s for s in raw_sids if str(s).strip() not in prohibited_ev_ids]
                    if len(clean_sids) != len(raw_sids):
                        meta["source_evidence_ids"] = clean_sids
                        changed = True
                auth_refs = meta.get("authoritative_refs")
                if isinstance(auth_refs, list):
                    clean_refs = [
                        r for r in auth_refs
                        if not (isinstance(r, dict) and str(r.get("evidence_id") or "").strip() in prohibited_ev_ids)
                        and "benchmark_ground_truth" not in str(r).lower()
                    ]
                    if len(clean_refs) != len(auth_refs):
                        meta["authoritative_refs"] = clean_refs
                        changed = True
                qflags = meta.get("quality_flags")
                if isinstance(qflags, list):
                    clean_qf = [q for q in qflags if "benchmark_ground_truth" not in str(q).lower()]
                    if len(clean_qf) != len(qflags):
                        meta["quality_flags"] = clean_qf
                        changed = True
                if changed:
                    node.metadata = meta
                aliases = getattr(node, "aliases", None)
                if isinstance(aliases, list):
                    clean_aliases = [
                        a for a in aliases
                        if "benchmark_ground_truth" not in str(a).lower()
                        and "detection objective prompt" not in str(a).lower()
                    ]
                    if len(clean_aliases) != len(aliases):
                        node.aliases = clean_aliases
                        changed = True
                if changed:
                    sanitized_canonical_count += 1
                clean_canon[node.canonical_entity_id] = node
                clean_canon[node.node_id] = node
            elif isinstance(node, EvidenceNode):
                clean_ev_by_id[node.evidence_id] = node
            clean_nodes[nid] = node

        clean_edges: Dict[str, KGEdge] = {}
        clean_out: Dict[str, List[KGEdge]] = {nid: [] for nid in clean_nodes}
        clean_in: Dict[str, List[KGEdge]] = {nid: [] for nid in clean_nodes}
        bgt_edges_stripped = 0
        for eid, edge in rt.edges.items():
            if edge.graph_scope == GraphScope.EVALUATION_ONLY:
                continue
            if edge.source_id in bgt_nids or edge.target_id in bgt_nids:
                bgt_edges_stripped += 1
                continue
            if edge.source_id not in clean_nodes or edge.target_id not in clean_nodes:
                continue
            clean_edges[eid] = edge
            clean_out[edge.source_id].append(edge)
            clean_in[edge.target_id].append(edge)

        for nid in clean_out:
            clean_out[nid].sort(key=lambda e: (e.relation_type.value, e.target_id, e.edge_id))
        for nid in clean_in:
            clean_in[nid].sort(key=lambda e: (e.relation_type.value, e.source_id, e.edge_id))

        node_type_counts = Counter(n.node_type.value for n in clean_nodes.values())
        rel_counts = Counter(e.relation_type.value for e in clean_edges.values())
        op_edges = sum(1 for e in clean_edges.values() if e.graph_scope == GraphScope.OPERATIONAL)
        ref_edges = sum(1 for e in clean_edges.values() if e.graph_scope == GraphScope.REFERENCE)

        v2_stats = dict(rt.stats)
        if built_stats:
            for key in (
                "projection_version",
                "unresolved_references_count",
                "isolated_conflicting_identities",
                "v1_v2_identity_mappings_count",
                "stix_loader_stats",
            ):
                if key in built_stats:
                    v2_stats[key] = built_stats[key]
        v2_stats.update({
            "total_nodes": len(clean_nodes),
            "total_edges": len(clean_edges),
            "total_runtime_nodes": len(clean_nodes),
            "total_runtime_edges": len(clean_edges),
            "counts_by_node_type": dict(sorted(node_type_counts.items())),
            "counts_by_relation": dict(sorted(rel_counts.items())),
            "operational_edges": op_edges,
            "reference_edges": ref_edges,
            "operational_and_reference_edge_count": op_edges + ref_edges,
            "evaluation_only_edge_count": 0,
            "bgt_evidence_nodes_stripped_on_build": len(bgt_nids),
            "bgt_edges_stripped_on_build": bgt_edges_stripped,
            "sanitized_canonical_entity_nodes": sanitized_canonical_count,
        })
        return RuntimeKnowledgeGraph(
            nodes=clean_nodes,
            edges=clean_edges,
            outgoing=clean_out,
            incoming=clean_in,
            evidence_by_id=clean_ev_by_id,
            canonical_entity_lookup=clean_canon,
            stats=v2_stats,
        )

    def build_runtime_and_evaluation(self) -> Tuple[RuntimeKnowledgeGraph, EvaluationLabelStore]:
        """Build full graph and return physically isolated runtime and evaluation stores (Phase KG-3.2)."""
        built = self.build()
        rt, eval_store = built.split_runtime_and_evaluation()
        if self.projection_version == "v2":
            rt = self._isolate_v2_runtime_graph(rt, built_stats=built.stats)
        return rt, eval_store

    def build_runtime_graph(self) -> RuntimeKnowledgeGraph:
        """Build and return isolated RuntimeKnowledgeGraph directly."""
        built = self.build()
        rt = built.to_runtime_graph()
        if self.projection_version != "v2":
            return rt
        return self._isolate_v2_runtime_graph(rt, built_stats=built.stats)

    def build_evaluation_store(self) -> EvaluationLabelStore:
        """Build and return EvaluationLabelStore directly."""
        built = self.build()
        return built.to_evaluation_store()

