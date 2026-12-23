"""Canonical Entity Graph Loader for Knowledge Graph v1 (KG v1).

Loads canonical threat entities across 13 supported types from disk
and connects them to known UnifiedEvidenceRecord nodes via deterministic
EVIDENCE_REFERS_TO edges.

Source File:
- outputs/v1_2_comparison/canonical_entities_v1_2.json

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.graph.graph_schema import (
    CanonicalEntityNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    GraphScope,
    KGEdge,
    RelationType,
    build_entity_node_id,
    build_evidence_node_id,
    generate_deterministic_edge_id,
    generate_scoped_edge_id,
)
from backend.graph.loaders.base_loader import BaseGraphLoader, GraphLoaderResult

DEFAULT_CANONICAL_ENTITIES_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "outputs"
    / "v1_2_comparison"
    / "canonical_entities_v1_2.json"
)

DEFAULT_CATALOG_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "outputs"
    / "retrieval_v1"
    / "evidence_catalog_cache.json"
)


def _compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hash of an entire file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _compute_record_hash(record: Any) -> str:
    """Compute deterministic SHA-256 of canonical JSON record."""
    canonical_json = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


class CanonicalEntityLoader(BaseGraphLoader):
    """Loads CanonicalEntityNode instances and Tier 1 EVIDENCE_REFERS_TO edges."""

    def __init__(
        self,
        canonical_entities_path: Optional[Union[Path, str]] = None,
        evidence_catalog_path: Optional[Union[Path, str]] = None,
        known_evidence_ids: Optional[Union[Set[str], List[str], Dict[str, str]]] = None,
        include_strong: bool = False,
        canonical_resolution_mode: str = "deterministic",
    ) -> None:
        """Initialize CanonicalEntityLoader.

        Args:
            canonical_entities_path: Path to canonical_entities_v1_2.json.
            evidence_catalog_path: Path to evidence_catalog_cache.json (used if known_evidence_ids is None).
            known_evidence_ids: Pre-resolved set/list of valid EvidenceNode IDs or dict of {evidence_id: evidence_role}.
            include_strong: If True, load Tier 2 STRONG entities (disabled by default in Tier 1 baseline).
        """
        self.canonical_entities_path = Path(canonical_entities_path) if canonical_entities_path else DEFAULT_CANONICAL_ENTITIES_PATH
        self.evidence_catalog_path = Path(evidence_catalog_path) if evidence_catalog_path else DEFAULT_CATALOG_PATH
        if isinstance(known_evidence_ids, dict):
            self.known_evidence_ids = set(known_evidence_ids.keys())
            self.known_evidence_roles: Dict[str, str] = {
                str(k).strip(): str(v).strip().lower() for k, v in known_evidence_ids.items()
            }
        elif known_evidence_ids is not None:
            self.known_evidence_ids = set(known_evidence_ids)
            self.known_evidence_roles = {}
        else:
            self.known_evidence_ids = None
            self.known_evidence_roles = {}
        if canonical_resolution_mode in ("deterministic_strong", "deterministic_and_strong") or include_strong:
            self.include_strong = True
            self.canonical_resolution_mode = "deterministic_strong"
        else:
            self.include_strong = False
            self.canonical_resolution_mode = "deterministic" 

    def load(self) -> GraphLoaderResult:
        """Execute extraction of CanonicalEntityNode objects and EVIDENCE_REFERS_TO edges."""
        if not self.canonical_entities_path.exists():
            raise FileNotFoundError(f"Canonical entities file not found: {self.canonical_entities_path}")

        extracted_at = datetime.now(timezone.utc).isoformat()
        file_hash = _compute_file_sha256(self.canonical_entities_path)

        # 1. Resolve known evidence IDs and epistemological roles
        valid_evidence_ids: Set[str] = set()
        valid_evidence_roles: Dict[str, str] = dict(self.known_evidence_roles)
        if self.known_evidence_ids is not None:
            valid_evidence_ids = set(self.known_evidence_ids)

        if self.evidence_catalog_path.exists():
            with open(self.evidence_catalog_path, "r", encoding="utf-8") as f:
                cat_data = json.load(f)
            records = cat_data.get("records", []) if isinstance(cat_data, dict) else cat_data
            for r in records:
                ev_id = r.get("evidence_id")
                if ev_id:
                    clean_id = str(ev_id).strip()
                    if self.known_evidence_ids is None:
                        valid_evidence_ids.add(clean_id)
                    if clean_id not in valid_evidence_roles:
                        valid_evidence_roles[clean_id] = str(r.get("evidence_role", "observation")).strip().lower()

        # 2. Ingest canonical entities
        with open(self.canonical_entities_path, "r", encoding="utf-8") as f:
            raw_entities = json.load(f)

        nodes: List[CanonicalEntityNode] = []
        edges: List[KGEdge] = []
        seen_edge_keys: Set[Tuple[str, str, str]] = set()

        canonical_entities_total_in_source = len(raw_entities)
        deterministic_entities_loaded = 0
        strong_entities_loaded = 0
        strong_entities_skipped_baseline = 0
        none_entities_skipped = 0
        evidence_refers_to_edges_created = 0
        unresolved_source_evidence_ids: Set[str] = set()
        counts_by_entity_type: Dict[str, int] = {}

        for item in raw_entities:
            strength = str(item.get("resolution_strength", "NONE")).upper()
            canonical_id = str(item.get("canonical_entity_id", "")).strip()
            entity_type = str(item.get("entity_type", "")).strip()
            aliases = item.get("aliases", [])
            source_evidence_ids = item.get("source_evidence_ids", [])
            canonical_value = str(item.get("canonical_value", ""))
            display_name = str(item.get("display_name", canonical_value or canonical_id))

            # Tier filtering rules:
            # - Tier 1: DETERMINISTIC loaded by default
            # - Tier 2: STRONG skipped in baseline unless include_strong=True
            # - Others (NONE / singletons): skipped from deterministic / strong resolution tiers
            if strength == "STRONG":
                if not self.include_strong:
                    strong_entities_skipped_baseline += 1
                    continue
                strong_entities_loaded += 1
                edge_tier = EdgeConfidenceTier.STRONG
                edge_confidence = 0.90
                is_deterministic_edge = False
            elif strength == "DETERMINISTIC":
                deterministic_entities_loaded += 1
                edge_tier = EdgeConfidenceTier.DETERMINISTIC
                edge_confidence = 1.0
                is_deterministic_edge = True
            else:
                # E.g. NONE (single_source_unmatched)
                none_entities_skipped += 1
                continue

            node_id = build_entity_node_id(canonical_id)
            rec_hash = _compute_record_hash(item)

            node = CanonicalEntityNode(
                node_id=node_id,
                canonical_entity_id=canonical_id,
                entity_type=entity_type,
                canonical_value=canonical_value,
                display_name=display_name,
                resolution_strength=strength,
                aliases=aliases,
                source_evidence_ids=source_evidence_ids,
                source=self.canonical_entities_path.name,
                provenance={
                    "source_file": self.canonical_entities_path.name,
                    "source_path": str(self.canonical_entities_path),
                    "file_hash": file_hash,
                    "record_hash": rec_hash,
                },
                metadata={
                    "source_names": item.get("source_names", []),
                    "resolution_basis": item.get("resolution_basis", []),
                    "quality_flags": item.get("quality_flags", []),
                    "authoritative_refs": item.get("authoritative_refs", []),
                },
            )
            nodes.append(node)
            counts_by_entity_type[entity_type] = counts_by_entity_type.get(entity_type, 0) + 1

            # 3. Create EVIDENCE_REFERS_TO edges for verified known evidence IDs
            for ev_id_raw in source_evidence_ids:
                ev_id = str(ev_id_raw).strip()
                if not ev_id:
                    continue

                if ev_id not in valid_evidence_ids:
                    # Do NOT fabricate an EvidenceNode; track as unresolved
                    unresolved_source_evidence_ids.add(ev_id)
                    continue

                ev_node_id = build_evidence_node_id(ev_id)
                edge_key = (ev_node_id, RelationType.EVIDENCE_REFERS_TO.value, node_id)
                if edge_key in seen_edge_keys:
                    continue
                seen_edge_keys.add(edge_key)

                ev_role = valid_evidence_roles.get(ev_id, "observation").strip().lower()
                if ev_role in ("benchmark_ground_truth", "ground_truth"):
                    edge_scope = GraphScope.EVALUATION_ONLY
                elif ev_role in ("reference_knowledge", "reference"):
                    edge_scope = GraphScope.REFERENCE
                else:
                    edge_scope = GraphScope.OPERATIONAL

                edge_id = generate_deterministic_edge_id(
                    ev_node_id, RelationType.EVIDENCE_REFERS_TO, node_id
                )
                edge_prov = EdgeProvenance(
                    source_file=self.canonical_entities_path.name,
                    source_path=str(self.canonical_entities_path),
                    source_collection="canonical_entities_v1_2",
                    source_record_id=canonical_id,
                    source_file_hash=file_hash,
                    source_record_hash=rec_hash,
                    loader_module="CanonicalEntityLoader",
                    extracted_at=extracted_at,
                    is_deterministic=is_deterministic_edge,
                )
                edge = KGEdge(
                    edge_id=edge_id,
                    source_id=ev_node_id,
                    target_id=node_id,
                    relation_type=RelationType.EVIDENCE_REFERS_TO,
                    confidence_tier=edge_tier,
                    confidence=edge_confidence,
                    graph_scope=edge_scope,
                    is_bidirectional=False,
                    provenance=edge_prov,
                    metadata={
                        "canonical_entity_id": canonical_id,
                        "entity_type": entity_type,
                        "resolution_strength": strength,
                        "evidence_role": ev_role,
                        "match_rule": item.get("resolution_basis", []),
                        "resolution_reason": ", ".join(item.get("resolution_basis", [])),
                        "traversability_status": edge_scope != GraphScope.EVALUATION_ONLY,
                    },
                )
                edges.append(edge)
                evidence_refers_to_edges_created += 1

        stats: Dict[str, Any] = {
            "canonical_resolution_mode": self.canonical_resolution_mode,
            "canonical_entities_total_in_source": canonical_entities_total_in_source,
            "deterministic_entities_loaded": deterministic_entities_loaded,
            "strong_entities_loaded": strong_entities_loaded,
            "strong_entities_skipped_baseline": strong_entities_skipped_baseline,
            "none_entities_skipped": none_entities_skipped,
            "evidence_refers_to_edges_created": evidence_refers_to_edges_created,
            "unresolved_source_evidence_ids": sorted(list(unresolved_source_evidence_ids)),
            "unresolved_source_evidence_count": len(unresolved_source_evidence_ids),
            "counts_by_entity_type": dict(sorted(counts_by_entity_type.items())),
            "total_nodes_loaded": len(nodes),
            "total_edges_loaded": len(edges),
        }

        return GraphLoaderResult(nodes=nodes, edges=edges, stats=stats)

