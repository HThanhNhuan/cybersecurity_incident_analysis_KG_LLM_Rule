"""MITRE ATT&CK Enterprise STIX 2.1 Graph Loader for Knowledge Graph v1 (KG v1).

Extracts detection strategies, analytics, and deterministic taxonomy relationships
(BELONGS_TO, SUBTECHNIQUE_OF, USES, DETECTS, HAS_ANALYTIC) grounded in local STIX data.

Important Architecture Rules:
1. Reuses CanonicalEntityNode for semantic ATT&CK entities (techniques, tactics, actors,
   malware, tools, campaigns). Does NOT synthesize a secondary ontology.
2. Creates distinct operational nodes for DetectionStrategyNode and AnalyticNode.
3. Strictly resolves semantic references against known CanonicalEntityNode identities.
   Default baseline mode resolves ONLY against DETERMINISTIC entities (resolution_strength == 'DETERMINISTIC').
   If a referenced entity is not present, records unresolved reference and creates NO dangling edge.
4. Preserves cryptographic file/object hashes and provenance on all nodes and edges.

Source File:
- datasets/attack-stix-data/enterprise-attack/enterprise-attack.json

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.graph.graph_schema import (
    AnalyticNode,
    BaseGraphNode,
    CanonicalEntityNode,
    DetectionStrategyNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    RelationType,
    TelemetrySourceNode,
    build_analytic_node_id,
    build_entity_node_id,
    build_strategy_node_id,
    generate_deterministic_edge_id,
)
from backend.graph.loaders.base_loader import BaseGraphLoader, GraphLoaderResult

DEFAULT_STIX_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "datasets"
    / "attack-stix-data"
    / "enterprise-attack"
    / "enterprise-attack.json"
)

DEFAULT_CANONICAL_ENTITIES_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "outputs"
    / "v1_2_comparison"
    / "canonical_entities_v1_2.json"
)

# Mapping from STIX object types to CanonicalEntity prefix
STIX_TYPE_TO_CANONICAL_PREFIX = {
    "attack-pattern": "attack_technique",
    "x-mitre-tactic": "attack_tactic",
    "intrusion-set": "threat_actor",
    "malware": "malware",
    "tool": "tool",
    "campaign": "campaign",
}

SUPPORTED_CANONICAL_RESOLUTION_MODES = (
    "deterministic",
    "deterministic_strong",
    "deterministic_and_strong",
    "all",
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


def _extract_mitre_external_id(stix_obj: Dict[str, Any]) -> Optional[str]:
    """Extract external MITRE identifier (e.g., 'T1552', 'DET0103', 'AN0110') from STIX object."""
    for ref in stix_obj.get("external_references", []):
        src = ref.get("source_name")
        if src in ("mitre-attack", "mitre-enterprise-attack") and "external_id" in ref:
            return str(ref["external_id"]).strip()
    return None


def _clean_canonical_key(key: str) -> str:
    """Normalize canonical key to prefix-free form (e.g. 'entity:attack_technique:T1552' -> 'attack_technique:T1552')."""
    k = key.strip()
    if k.startswith("entity:"):
        return k[len("entity:"):]
    return k


class MITREAttackSTIXLoader(BaseGraphLoader):
    """Loads operational detection strategies, analytics, and deterministic ATT&CK taxonomy edges."""

    def __init__(
        self,
        stix_path: Optional[Union[Path, str]] = None,
        canonical_entities_path: Optional[Union[Path, str]] = None,
        canonical_entity_ids: Optional[Union[Set[str], List[str]]] = None,
        canonical_resolution_mode: str = "deterministic",
        projection_version: str = "v1",
        evidence_records: Optional[List[EvidenceNode]] = None,
        deterministic_timestamp: Optional[str] = None,
    ) -> None:
        """Initialize MITREAttackSTIXLoader.

        Args:
            stix_path: Path to enterprise-attack.json.
            canonical_entities_path: Path to canonical_entities_v1_2.json (used if canonical_entity_ids is None).
            canonical_entity_ids: Explicit set of pre-loaded CanonicalEntity identifiers or node IDs.
            canonical_resolution_mode: Resolution filter when reading canonical_entities_path:
                - 'deterministic' [DEFAULT]: loads only entities where resolution_strength == 'DETERMINISTIC'.
                - 'deterministic_and_strong': loads 'DETERMINISTIC' and 'STRONG' entities (for ablation).
                - 'all': loads all entities regardless of resolution strength (diagnostic only).
        """
        if canonical_resolution_mode not in SUPPORTED_CANONICAL_RESOLUTION_MODES:
            raise ValueError(
                f"Unsupported canonical_resolution_mode '{canonical_resolution_mode}'. "
                f"Must be one of {SUPPORTED_CANONICAL_RESOLUTION_MODES}."
            )

        self.stix_path = Path(stix_path) if stix_path else DEFAULT_STIX_PATH
        self.canonical_entities_path = Path(canonical_entities_path) if canonical_entities_path else DEFAULT_CANONICAL_ENTITIES_PATH
        self.canonical_resolution_mode = canonical_resolution_mode
        if projection_version not in ("v1", "v2"):
            raise ValueError(f"Unsupported projection_version '{projection_version}'. Must be 'v1' or 'v2'.")
        self.projection_version = projection_version
        self.evidence_records = list(evidence_records or [])
        self.deterministic_timestamp = deterministic_timestamp
        self.canonical_entity_ids = (
            {_clean_canonical_key(cid) for cid in canonical_entity_ids}
            if canonical_entity_ids is not None
            else None
        )

    def load(self) -> GraphLoaderResult:
        """Execute deterministic extraction of STIX operational nodes and taxonomy edges."""
        if not self.stix_path.exists():
            raise FileNotFoundError(f"MITRE STIX file not found: {self.stix_path}")

        extracted_at = (
            self.deterministic_timestamp or "2026-10-09T00:00:00+00:00"
            if self.projection_version == "v2"
            else datetime.now(timezone.utc).isoformat()
        )
        file_hash = _compute_file_sha256(self.stix_path)

        # 1. Resolve known canonical entity keys based on tier rules
        known_canonical_keys: Set[str] = set()
        if self.canonical_entity_ids is not None:
            known_canonical_keys = set(self.canonical_entity_ids)
        elif self.canonical_entities_path.exists():
            with open(self.canonical_entities_path, "r", encoding="utf-8") as f:
                c_data = json.load(f)
            for item in c_data:
                strength = str(item.get("resolution_strength", "NONE")).upper()
                if self.canonical_resolution_mode == "deterministic":
                    if strength != "DETERMINISTIC":
                        continue
                elif self.canonical_resolution_mode in ("deterministic_strong", "deterministic_and_strong"):
                    if strength not in ("DETERMINISTIC", "STRONG"):
                        continue
                # If mode == "all", all items included

                cid = item.get("canonical_entity_id")
                if cid:
                    known_canonical_keys.add(_clean_canonical_key(str(cid)))

        # 2. Ingest STIX JSON
        with open(self.stix_path, "r", encoding="utf-8") as f:
            stix_doc = json.load(f)

        raw_objects = stix_doc.get("objects", []) if isinstance(stix_doc, dict) else []

        nodes: List[BaseGraphNode] = []
        edges: List[KGEdge] = []
        seen_edge_keys: Set[Tuple[str, str, str]] = set()

        # Primary lookup tables by STIX ID
        stix_by_id: Dict[str, Dict[str, Any]] = {}
        tactics_by_shortname: Dict[str, str] = {}  # shortname -> 'attack_tactic:TAxxxx'

        strategies: List[Dict[str, Any]] = []
        analytics: List[Dict[str, Any]] = []
        techniques: List[Dict[str, Any]] = []
        tactics_objs: List[Dict[str, Any]] = []
        data_components: List[Dict[str, Any]] = []
        relationships: List[Dict[str, Any]] = []
        revoked_or_deprecated_skipped: List[Dict[str, Any]] = []
        stix_id_to_node_info: Dict[str, Tuple[str, str]] = {}  # stix_id -> (graph_node_id, external_id)

        for obj in raw_objects:
            obj_id = obj.get("id")
            if not obj_id:
                continue
            otype = obj.get("type")

            if self.projection_version == "v2" and (obj.get("revoked", False) or obj.get("x_mitre_deprecated", False)):
                if otype in ("attack-pattern", "x-mitre-tactic", "x-mitre-detection-strategy", "x-mitre-analytic", "x-mitre-data-component", "relationship"):
                    revoked_or_deprecated_skipped.append({
                        "stix_id": obj_id,
                        "type": otype,
                        "external_id": _extract_mitre_external_id(obj),
                        "revoked": bool(obj.get("revoked", False)),
                        "deprecated": bool(obj.get("x_mitre_deprecated", False)),
                    })
                    continue

            stix_by_id[obj_id] = obj

            if otype == "x-mitre-detection-strategy":
                strategies.append(obj)
            elif otype == "x-mitre-analytic":
                analytics.append(obj)
            elif otype == "attack-pattern":
                techniques.append(obj)
            elif otype == "x-mitre-tactic":
                tactics_objs.append(obj)
                shortname = obj.get("x_mitre_shortname")
                ext_id = _extract_mitre_external_id(obj)
                if shortname and ext_id:
                    tactics_by_shortname[shortname] = f"attack_tactic:{ext_id}"
            elif otype == "x-mitre-data-component":
                data_components.append(obj)
            elif otype == "relationship":
                relationships.append(obj)

        # 3. Create Operational Nodes
        # 3A. DetectionStrategyNode
        strategies_loaded = 0
        for strat in strategies:
            strat_ext_id = _extract_mitre_external_id(strat)
            if not strat_ext_id:
                continue
            strat_node_id = build_strategy_node_id(strat_ext_id)
            strat_node = DetectionStrategyNode(
                node_id=strat_node_id,
                strategy_id=strat_ext_id,
                stix_id=strat["id"],
                name=strat.get("name", f"Detection Strategy {strat_ext_id}"),
                source=self.stix_path.name,
                provenance={
                    "source_file": self.stix_path.name,
                    "source_path": str(self.stix_path),
                    "file_hash": file_hash,
                    "record_hash": _compute_record_hash(strat),
                },
                metadata={
                    "stix_id": strat["id"],
                    "strategy_id": strat_ext_id,
                },
            )
            nodes.append(strat_node)
            stix_id_to_node_info[strat["id"]] = (strat_node_id, strat_ext_id)
            strategies_loaded += 1

        # 3B. AnalyticNode
        analytics_loaded = 0
        for an in analytics:
            an_ext_id = _extract_mitre_external_id(an)
            if not an_ext_id:
                continue
            an_node_id = build_analytic_node_id(an_ext_id)
            an_node = AnalyticNode(
                node_id=an_node_id,
                analytic_id=an_ext_id,
                stix_id=an["id"],
                name=an.get("name", f"Analytic {an_ext_id}"),
                log_sources=an.get("x_mitre_log_source_references", []),
                source=self.stix_path.name,
                provenance={
                    "source_file": self.stix_path.name,
                    "source_path": str(self.stix_path),
                    "file_hash": file_hash,
                    "record_hash": _compute_record_hash(an),
                },
                metadata={
                    "stix_id": an["id"],
                    "analytic_id": an_ext_id,
                    "platforms": an.get("x_mitre_platforms", []),
                },
            )
            nodes.append(an_node)
            stix_id_to_node_info[an["id"]] = (an_node_id, an_ext_id)
            analytics_loaded += 1

        # 3C. V2 Authoritative STIX Reference Materialization (Techniques, Tactics, Data Components)
        v2_materialized_techniques = 0
        v2_materialized_tactics = 0
        v2_materialized_telemetry = 0
        quarantined_v1_identities: List[Dict[str, Any]] = []
        if self.projection_version == "v2":
            active_stix_attack_keys: Set[str] = set()
            for tech in techniques:
                ext_id = _extract_mitre_external_id(tech)
                if ext_id:
                    active_stix_attack_keys.add(f"attack_technique:{ext_id}")
            for tac in tactics_objs:
                ext_id = _extract_mitre_external_id(tac)
                if ext_id:
                    active_stix_attack_keys.add(f"attack_tactic:{ext_id}")

            # Reconcile V1 canonical ATT&CK identities against active STIX (F02)
            for k in sorted(list(known_canonical_keys)):
                if (k.startswith("attack_technique:") or k.startswith("attack_tactic:")) and k not in active_stix_attack_keys:
                    known_canonical_keys.discard(k)
                    quarantined_v1_identities.append({
                        "canonical_key": k,
                        "node_id": build_entity_node_id(k),
                        "reason": "INACTIVE_REVOKED_OR_ABSENT_IN_ACTIVE_STIX",
                    })

            for tech in techniques:
                ext_id = _extract_mitre_external_id(tech)
                if not ext_id:
                    continue
                ckey = f"attack_technique:{ext_id}"
                nid = build_entity_node_id(ckey)
                stix_id_to_node_info[tech["id"]] = (nid, ext_id)
                if ckey not in known_canonical_keys:
                    known_canonical_keys.add(ckey)
                    platforms = [p for p in (tech.get("x_mitre_platforms") or []) if isinstance(p, str)]
                    stix_aliases = [a for a in (tech.get("aliases") or []) if isinstance(a, str) and a.strip() and a.strip() != ext_id]
                    nodes.append(
                        CanonicalEntityNode(
                            node_id=nid,
                            canonical_entity_id=ckey,
                            entity_type="attack_technique",
                            canonical_value=tech.get("name") or ext_id,
                            display_name=tech.get("name") or ext_id,
                            name=tech.get("name") or ext_id,
                            resolution_strength="AUTHORITATIVE_STIX",
                            aliases=[ext_id] + stix_aliases,
                            source=self.stix_path.name,
                            provenance={
                                "source_file": self.stix_path.name,
                                "source_path": str(self.stix_path),
                                "file_hash": file_hash,
                                "record_hash": _compute_record_hash(tech),
                                "stix_id": tech["id"],
                                "external_id": ext_id,
                                "materialization_origin": "AUTHORITATIVE_STIX_REFERENCE",
                            },
                            metadata={
                                "stix_id": tech["id"],
                                "external_id": ext_id,
                                "platforms": platforms,
                                "revoked": False,
                                "deprecated": False,
                            },
                        )
                    )
                    v2_materialized_techniques += 1

            for tac in tactics_objs:
                ext_id = _extract_mitre_external_id(tac)
                if not ext_id:
                    continue
                ckey = f"attack_tactic:{ext_id}"
                nid = build_entity_node_id(ckey)
                stix_id_to_node_info[tac["id"]] = (nid, ext_id)
                if ckey not in known_canonical_keys:
                    known_canonical_keys.add(ckey)
                    shortname = str(tac.get("x_mitre_shortname") or "")
                    nodes.append(
                        CanonicalEntityNode(
                            node_id=nid,
                            canonical_entity_id=ckey,
                            entity_type="attack_tactic",
                            canonical_value=tac.get("name") or ext_id,
                            display_name=tac.get("name") or ext_id,
                            name=tac.get("name") or ext_id,
                            resolution_strength="AUTHORITATIVE_STIX",
                            aliases=[ext_id],
                            source=self.stix_path.name,
                            provenance={
                                "source_file": self.stix_path.name,
                                "source_path": str(self.stix_path),
                                "file_hash": file_hash,
                                "record_hash": _compute_record_hash(tac),
                                "stix_id": tac["id"],
                                "external_id": ext_id,
                                "materialization_origin": "AUTHORITATIVE_STIX_REFERENCE",
                            },
                            metadata={
                                "stix_id": tac["id"],
                                "external_id": ext_id,
                                "shortname": shortname,
                                "revoked": False,
                                "deprecated": False,
                            },
                        )
                    )
                    v2_materialized_tactics += 1

            for dc in data_components:
                ext_id = _extract_mitre_external_id(dc)
                if not ext_id:
                    continue
                dc_nid = f"telemetry:{ext_id.lower()}"
                stix_id_to_node_info[dc["id"]] = (dc_nid, ext_id)
                nodes.append(
                    TelemetrySourceNode(
                        node_id=dc_nid,
                        name=f"MITRE Data Component ({ext_id}: {dc.get('name', ext_id)})",
                        source=self.stix_path.name,
                        source_name=ext_id,
                        normalized_name=ext_id.lower(),
                        provenance={
                            "source_file": self.stix_path.name,
                            "source_path": str(self.stix_path),
                            "file_hash": file_hash,
                            "record_hash": _compute_record_hash(dc),
                            "stix_id": dc["id"],
                            "external_id": ext_id,
                        },
                        metadata={"stix_id": dc["id"], "external_id": ext_id},
                    )
                )
                v2_materialized_telemetry += 1

        # Edge statistics
        edges_by_relation: Dict[str, int] = {
            RelationType.BELONGS_TO.value: 0,
            RelationType.SUBTECHNIQUE_OF.value: 0,
            RelationType.USES.value: 0,
            RelationType.DETECTS.value: 0,
            RelationType.HAS_ANALYTIC.value: 0,
            RelationType.EVIDENCE_REFERS_TO.value: 0,
        }
        unresolved_references: List[Dict[str, Any]] = []

        def add_deterministic_edge(
            source_id: str,
            relation_type: RelationType,
            target_id: str,
            source_record_id: str,
            record_obj: Any,
            rel_metadata: Optional[Dict[str, Any]] = None,
        ) -> bool:
            key = (source_id, relation_type.value, target_id)
            if key in seen_edge_keys:
                return False
            seen_edge_keys.add(key)

            edge_id = generate_deterministic_edge_id(source_id, relation_type, target_id)
            rec_hash = _compute_record_hash(record_obj)
            prov = EdgeProvenance(
                source_file=self.stix_path.name,
                source_path=str(self.stix_path),
                source_collection="mitre_enterprise_attack",
                source_record_id=source_record_id,
                source_file_hash=file_hash,
                source_record_hash=rec_hash,
                loader_module="MITREAttackSTIXLoader",
                extracted_at=extracted_at,
                is_deterministic=True,
            )
            edge = KGEdge(
                edge_id=edge_id,
                source_id=source_id,
                target_id=target_id,
                relation_type=relation_type,
                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                confidence=1.0,
                is_bidirectional=False,
                graph_scope=GraphScope.REFERENCE,
                provenance=prov,
                metadata=rel_metadata or {},
            )
            edges.append(edge)
            edges_by_relation[relation_type.value] += 1
            return True

        # Helper to resolve STIX object to canonical entity key
        def resolve_canonical_key(stix_obj: Dict[str, Any]) -> Optional[str]:
            otype = stix_obj.get("type", "")
            pfx = STIX_TYPE_TO_CANONICAL_PREFIX.get(otype)
            if not pfx:
                return None
            ext_id = _extract_mitre_external_id(stix_obj)
            if not ext_id:
                return None
            return f"{pfx}:{ext_id}"

        # 4. Implement Deterministic Relations
        # 4A. BELONGS_TO: attack_technique -> attack_tactic from kill_chain_phases
        for tech in techniques:
            tech_key = resolve_canonical_key(tech)
            if not tech_key:
                continue

            for phase in tech.get("kill_chain_phases", []):
                pname = phase.get("phase_name")
                tactic_key = tactics_by_shortname.get(pname)
                if not tactic_key:
                    unresolved_references.append({
                        "relation": "BELONGS_TO",
                        "source": tech_key,
                        "reason": f"Unknown tactic shortname: {pname}",
                    })
                    continue

                # Both source and target must exist in known_canonical_keys
                if tech_key not in known_canonical_keys or tactic_key not in known_canonical_keys:
                    unresolved_references.append({
                        "relation": "BELONGS_TO",
                        "source": tech_key,
                        "target": tactic_key,
                        "missing": [k for k in (tech_key, tactic_key) if k not in known_canonical_keys],
                    })
                    continue

                src_node_id = build_entity_node_id(tech_key)
                tgt_node_id = build_entity_node_id(tactic_key)
                add_deterministic_edge(
                    source_id=src_node_id,
                    relation_type=RelationType.BELONGS_TO,
                    target_id=tgt_node_id,
                    source_record_id=tech["id"],
                    record_obj=tech,
                    rel_metadata={"kill_chain_phase": pname},
                )

        # 4B. HAS_ANALYTIC: DetectionStrategyNode -> AnalyticNode from x_mitre_analytic_refs
        for strat in strategies:
            strat_ext_id = _extract_mitre_external_id(strat)
            if not strat_ext_id:
                continue
            strat_node_id = build_strategy_node_id(strat_ext_id)

            for aref in strat.get("x_mitre_analytic_refs", []):
                an_obj = stix_by_id.get(aref)
                if not an_obj:
                    unresolved_references.append({
                        "relation": "HAS_ANALYTIC",
                        "source": strat_node_id,
                        "target_ref": aref,
                        "reason": "Referenced analytic STIX object not found",
                    })
                    continue

                an_ext_id = _extract_mitre_external_id(an_obj)
                if not an_ext_id:
                    continue
                an_node_id = build_analytic_node_id(an_ext_id)

                add_deterministic_edge(
                    source_id=strat_node_id,
                    relation_type=RelationType.HAS_ANALYTIC,
                    target_id=an_node_id,
                    source_record_id=strat["id"],
                    record_obj=strat,
                    rel_metadata={"analytic_stix_id": aref},
                )

        # 4C. Relationships: SUBTECHNIQUE_OF, USES, DETECTS
        for rel in relationships:
            rtype = rel.get("relationship_type")
            src_ref = rel.get("source_ref")
            tgt_ref = rel.get("target_ref")
            src_obj = stix_by_id.get(src_ref)
            tgt_obj = stix_by_id.get(tgt_ref)

            if not src_obj or not tgt_obj:
                continue

            if rtype == "subtechnique-of":
                # SUBTECHNIQUE_OF: attack_technique (sub) -> attack_technique (parent)
                src_key = resolve_canonical_key(src_obj)
                tgt_key = resolve_canonical_key(tgt_obj)
                if not src_key or not tgt_key:
                    continue

                if src_key not in known_canonical_keys or tgt_key not in known_canonical_keys:
                    unresolved_references.append({
                        "relation": "SUBTECHNIQUE_OF",
                        "relationship_id": rel["id"],
                        "source": src_key,
                        "target": tgt_key,
                        "missing": [k for k in (src_key, tgt_key) if k not in known_canonical_keys],
                    })
                    continue

                src_node_id = build_entity_node_id(src_key)
                tgt_node_id = build_entity_node_id(tgt_key)
                add_deterministic_edge(
                    source_id=src_node_id,
                    relation_type=RelationType.SUBTECHNIQUE_OF,
                    target_id=tgt_node_id,
                    source_record_id=rel["id"],
                    record_obj=rel,
                )

            elif rtype == "uses":
                # USES: threat_actor / malware / tool / campaign -> attack_technique
                if tgt_obj.get("type") != "attack-pattern":
                    continue
                src_type = src_obj.get("type")
                if src_type not in ("intrusion-set", "malware", "tool", "campaign"):
                    continue

                src_key = resolve_canonical_key(src_obj)
                tgt_key = resolve_canonical_key(tgt_obj)
                if not src_key or not tgt_key:
                    continue

                if src_key not in known_canonical_keys or tgt_key not in known_canonical_keys:
                    unresolved_references.append({
                        "relation": "USES",
                        "relationship_id": rel["id"],
                        "source": src_key,
                        "target": tgt_key,
                        "missing": [k for k in (src_key, tgt_key) if k not in known_canonical_keys],
                    })
                    continue

                src_node_id = build_entity_node_id(src_key)
                tgt_node_id = build_entity_node_id(tgt_key)
                add_deterministic_edge(
                    source_id=src_node_id,
                    relation_type=RelationType.USES,
                    target_id=tgt_node_id,
                    source_record_id=rel["id"],
                    record_obj=rel,
                    rel_metadata={"source_stix_type": src_type},
                )

            elif rtype == "detects":
                # DETECTS: DetectionStrategyNode -> attack_technique
                if src_obj.get("type") != "x-mitre-detection-strategy":
                    continue
                if tgt_obj.get("type") != "attack-pattern":
                    continue

                strat_ext_id = _extract_mitre_external_id(src_obj)
                tgt_key = resolve_canonical_key(tgt_obj)
                if not strat_ext_id or not tgt_key:
                    continue

                if tgt_key not in known_canonical_keys:
                    unresolved_references.append({
                        "relation": "DETECTS",
                        "relationship_id": rel["id"],
                        "source_strategy": strat_ext_id,
                        "target": tgt_key,
                        "missing": [tgt_key],
                    })
                    continue

                src_node_id = build_strategy_node_id(strat_ext_id)
                tgt_node_id = build_entity_node_id(tgt_key)
                add_deterministic_edge(
                    source_id=src_node_id,
                    relation_type=RelationType.DETECTS,
                    target_id=tgt_node_id,
                    source_record_id=rel["id"],
                    record_obj=rel,
                )

        # 4F. V2 Deterministic EVIDENCE_REFERS_TO for MITRE Evidence Documents (F03)
        unmapped_mitre_evidence: List[Dict[str, Any]] = []
        if self.projection_version == "v2" and self.evidence_records:
            for ev in self.evidence_records:
                if str(getattr(ev, "source", "")).strip() != "mitre_attack":
                    continue
                prov = getattr(ev, "provenance", None) or {}
                src_stix_id = str(prov.get("source_record_id") or "").strip()
                norm_val = str(getattr(ev, "normalized_value", "") or "").strip()
                if not src_stix_id or not norm_val:
                    unmapped_mitre_evidence.append({
                        "evidence_id": ev.evidence_id,
                        "evidence_type": ev.evidence_type,
                        "normalized_value": norm_val or None,
                        "source_record_id": src_stix_id or None,
                        "reason": "MISSING_REQUIRED_DUAL_KEY_IDENTIFIER",
                    })
                    continue
                if src_stix_id not in stix_id_to_node_info or src_stix_id not in stix_by_id:
                    unmapped_mitre_evidence.append({
                        "evidence_id": ev.evidence_id,
                        "evidence_type": ev.evidence_type,
                        "normalized_value": norm_val,
                        "source_record_id": src_stix_id,
                        "reason": "SOURCE_STIX_OBJECT_MISSING_OR_REVOKED",
                    })
                    continue
                tgt_node_id, tgt_ext_id = stix_id_to_node_info[src_stix_id]
                if not tgt_ext_id or norm_val.upper() != tgt_ext_id.upper():
                    unmapped_mitre_evidence.append({
                        "evidence_id": ev.evidence_id,
                        "evidence_type": ev.evidence_type,
                        "normalized_value": norm_val,
                        "source_record_id": src_stix_id,
                        "reason": f"EXTERNAL_ID_MISMATCH ({norm_val} != {tgt_ext_id})",
                    })
                    continue
                stix_obj = stix_by_id[src_stix_id]
                derived_rel_hash = _compute_record_hash({
                    "evidence_id": ev.evidence_id,
                    "source_stix_id": src_stix_id,
                    "external_id": tgt_ext_id,
                    "target_node_id": tgt_node_id,
                })
                add_deterministic_edge(
                    source_id=ev.node_id,
                    relation_type=RelationType.EVIDENCE_REFERS_TO,
                    target_id=tgt_node_id,
                    source_record_id=src_stix_id,
                    record_obj=stix_obj,
                    rel_metadata={
                        "derivation": "exact_stix_id_and_external_id_match",
                        "external_id": tgt_ext_id,
                        "derived_relationship_hash": derived_rel_hash,
                        "evidence_id": ev.evidence_id,
                        "evidence_source_record_hash": prov.get("source_record_hash"),
                        "evidence_source_file": prov.get("source_file"),
                    },
                )

        stats: Dict[str, Any] = {
            "projection_version": self.projection_version,
            "total_stix_objects": len(raw_objects),
            "canonical_resolution_mode": self.canonical_resolution_mode,
            "canonical_entities_indexed": len(known_canonical_keys),
            "quarantined_v1_identities_count": len(quarantined_v1_identities),
            "quarantined_v1_identities": quarantined_v1_identities,
            "canonical_entities_indexed": len(known_canonical_keys),
            "strategies_loaded": strategies_loaded,
            "analytics_loaded": analytics_loaded,
            "v2_materialized_techniques": v2_materialized_techniques,
            "v2_materialized_tactics": v2_materialized_tactics,
            "v2_materialized_telemetry": v2_materialized_telemetry,
            "revoked_or_deprecated_skipped_count": len(revoked_or_deprecated_skipped),
            "revoked_or_deprecated_skipped_sample": revoked_or_deprecated_skipped[:25],
            "unmapped_mitre_evidence_count": len(unmapped_mitre_evidence),
            "unmapped_mitre_evidence_sample": unmapped_mitre_evidence[:25],
            "total_nodes_loaded": len(nodes),
            "edges_by_relation": dict(edges_by_relation),
            "total_edges_loaded": len(edges),
            "unresolved_reference_count": len(unresolved_references),
            "unresolved_references_sample": unresolved_references[:50],
        }

        return GraphLoaderResult(nodes=nodes, edges=edges, stats=stats)

