"""CTI-REALM Benchmark Graph Loader for Knowledge Graph v1 (KG v1).

Extracts deterministic benchmark scenario nodes, operational evidence links,
telemetry requirements, and technique mappings from local CTI-REALM benchmark files.

Grounding Files:
- datasets/inspect_evals/src/inspect_evals/cti_realm/data/dataset_samples_stratified_50.jsonl
- datasets/inspect_evals/src/inspect_evals/cti_realm/data/dataset_answers_stratified_50.jsonl
- outputs/retrieval_v1/evidence_catalog_cache.json

Design Reference: docs/KG_V1_DESIGN.md
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.graph.graph_schema import (
    BenchmarkScenarioNode,
    EdgeConfidenceTier,
    EdgeProvenance,
    EvidenceNode,
    GraphScope,
    KGEdge,
    NodeType,
    RelationType,
    TelemetrySourceNode,
    build_evidence_node_id,
    build_scenario_node_id,
    build_telemetry_node_id,
    generate_deterministic_edge_id,
)
from backend.graph.loaders.base_loader import BaseGraphLoader, GraphLoaderResult

DEFAULT_SAMPLES_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "datasets"
    / "inspect_evals"
    / "src"
    / "inspect_evals"
    / "cti_realm"
    / "data"
    / "dataset_samples_stratified_50.jsonl"
)

DEFAULT_ANSWERS_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "datasets"
    / "inspect_evals"
    / "src"
    / "inspect_evals"
    / "cti_realm"
    / "data"
    / "dataset_answers_stratified_50.jsonl"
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


class CTIRealmGraphLoader(BaseGraphLoader):
    """Loads deterministic benchmark scenario and evidence graph topology from CTI-REALM."""

    def __init__(
        self,
        samples_path: Optional[Union[Path, str]] = None,
        answers_path: Optional[Union[Path, str]] = None,
        catalog_cache_path: Optional[Union[Path, str]] = None,
        canonical_entities_path: Optional[Union[Path, str]] = None,
        include_semantic_techniques: bool = False,
    ) -> None:
        if include_semantic_techniques:
            raise NotImplementedError(
                "Semantic technique entity synthesis is disabled in Phase KG-1. "
                "Canonical entities must be loaded via CanonicalEntityLoader in Phase KG-2."
            )
        self.samples_path = Path(samples_path) if samples_path else DEFAULT_SAMPLES_PATH
        self.answers_path = Path(answers_path) if answers_path else DEFAULT_ANSWERS_PATH
        self.catalog_cache_path = Path(catalog_cache_path) if catalog_cache_path else DEFAULT_CATALOG_PATH
        self.canonical_entities_path = Path(canonical_entities_path) if canonical_entities_path else None
        self.include_semantic_techniques = False

    def load(self) -> GraphLoaderResult:
        """Execute deterministic extraction of CTI-REALM graph topology."""
        if not self.samples_path.exists():
            raise FileNotFoundError(f"CTI-REALM samples file not found: {self.samples_path}")
        if not self.answers_path.exists():
            raise FileNotFoundError(f"CTI-REALM answers file not found: {self.answers_path}")
        if not self.catalog_cache_path.exists():
            raise FileNotFoundError(f"Evidence catalog cache not found: {self.catalog_cache_path}")

        extracted_at = datetime.now(timezone.utc).isoformat()
        samples_hash = _compute_file_sha256(self.samples_path)
        answers_hash = _compute_file_sha256(self.answers_path)

        # 1. Load answers index by id
        answers_by_id: Dict[str, Dict[str, Any]] = {}
        with open(self.answers_path, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if not line_str:
                    continue
                item = json.loads(line_str)
                task_id = item.get("id")
                if task_id:
                    answers_by_id[task_id] = item

        # 2. Index relevant evidence records from catalog
        with open(self.catalog_cache_path, "r", encoding="utf-8") as f:
            cat_data = json.load(f)

        raw_records = cat_data.get("records", []) if isinstance(cat_data, dict) else cat_data
        catalog_by_task: Dict[str, List[Dict[str, Any]]] = {}
        for r in raw_records:
            prov = r.get("provenance", {})
            coll = prov.get("source_collection")
            tid = prov.get("source_record_id")
            if coll == "cti_realm_benchmark" and tid:
                catalog_by_task.setdefault(tid, []).append(r)

        # Output containers
        nodes_by_id: Dict[str, Any] = {}
        edges: List[KGEdge] = []
        seen_edge_keys: Set[Tuple[str, str, str]] = set()

        # Operational counters
        stat_scenarios = 0
        stat_telemetry_req_edges = 0
        stat_telemetry_ev_edges = 0
        stat_technique_ev_edges = 0
        stat_detection_edges = 0
        stat_related_edges = 0
        stat_grounded_telemetry_edges = 0
        stat_semantic_technique_edges = 0

        skipped_missing_answers: List[str] = []
        skipped_missing_evidence: List[Dict[str, Any]] = []

        # Helper to safely add edge avoiding logical duplicates
        def add_edge_if_unique(edge: KGEdge) -> None:
            # All CTI-REALM benchmark ground-truth edges are evaluation-only artifacts
            edge.graph_scope = GraphScope.EVALUATION_ONLY
            key = (edge.source_id, edge.relation_type.value, edge.target_id)
            if key not in seen_edge_keys:
                seen_edge_keys.add(key)
                edges.append(edge)

        # 3. Process each sample record
        with open(self.samples_path, "r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if not line_str:
                    continue
                sample = json.loads(line_str)
                task_id = sample.get("id")
                if not task_id:
                    continue

                stat_scenarios += 1
                sample_rec_hash = _compute_record_hash(sample)

                # A. Create BenchmarkScenarioNode
                scenario_node_id = build_scenario_node_id(task_id)
                scenario_node = BenchmarkScenarioNode(
                    node_id=scenario_node_id,
                    task_id=task_id,
                    simulation=sample.get("simulation"),
                    source_file=self.samples_path.name,
                    source_record_hash=sample_rec_hash,
                    provenance={
                        "source_file": self.samples_path.name,
                        "source_path": str(self.samples_path),
                        "file_hash": samples_hash,
                        "record_hash": sample_rec_hash,
                    },
                    metadata={
                        "task_id": task_id,
                        "simulation": sample.get("simulation"),
                    },
                )
                nodes_by_id[scenario_node_id] = scenario_node

                task_evs = catalog_by_task.get(task_id, [])

                # B. Process Detection Objective (join with answers)
                if task_id not in answers_by_id:
                    skipped_missing_answers.append(task_id)
                else:
                    answer_record = answers_by_id[task_id]
                    answer_rec_hash = _compute_record_hash(answer_record)
                    det_evs = [e for e in task_evs if e.get("evidence_type") == "detection"]
                    if not det_evs:
                        skipped_missing_evidence.append({"task_id": task_id, "missing_type": "detection"})
                    for det_ev in det_evs:
                        ev_id = det_ev["evidence_id"]
                        ev_node_id = build_evidence_node_id(ev_id)
                        if ev_node_id not in nodes_by_id:
                            nodes_by_id[ev_node_id] = EvidenceNode(
                                node_id=ev_node_id,
                                evidence_id=ev_id,
                                evidence_role=det_ev.get("evidence_role", "benchmark_ground_truth"),
                                evidence_type=det_ev.get("evidence_type", "detection"),
                                raw_value=det_ev.get("raw_value", ""),
                                normalized_value=det_ev.get("normalized_value", ""),
                                context=det_ev.get("context", ""),
                                quality_flags=det_ev.get("quality_flags", []),
                                source_record_id=task_id,
                                provenance=det_ev.get("provenance"),
                            )

                        # Scenario -> HAS_DETECTION_OBJECTIVE -> Evidence
                        det_edge_id = generate_deterministic_edge_id(
                            scenario_node_id, RelationType.HAS_DETECTION_OBJECTIVE, ev_node_id
                        )
                        add_edge_if_unique(
                            KGEdge(
                                edge_id=det_edge_id,
                                source_id=scenario_node_id,
                                target_id=ev_node_id,
                                relation_type=RelationType.HAS_DETECTION_OBJECTIVE,
                                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                                confidence=1.0,
                                graph_scope=GraphScope.EVALUATION_ONLY,
                                provenance=EdgeProvenance(
                                    source_file=self.answers_path.name,
                                    source_path=str(self.answers_path),
                                    source_collection="cti_realm_benchmark",
                                    source_record_id=task_id,
                                    source_file_hash=answers_hash,
                                    source_record_hash=answer_rec_hash,
                                    loader_module="CTIRealmGraphLoader",
                                    extracted_at=extracted_at,
                                    is_deterministic=True,
                                ),
                            )
                        )
                        stat_detection_edges += 1

                        # Evidence -> RELATED_TO_SCENARIO -> Scenario
                        rel_edge_id = generate_deterministic_edge_id(
                            ev_node_id, RelationType.RELATED_TO_SCENARIO, scenario_node_id
                        )
                        add_edge_if_unique(
                            KGEdge(
                                edge_id=rel_edge_id,
                                source_id=ev_node_id,
                                target_id=scenario_node_id,
                                relation_type=RelationType.RELATED_TO_SCENARIO,
                                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                                confidence=1.0,
                                graph_scope=GraphScope.EVALUATION_ONLY,
                                provenance=EdgeProvenance(
                                    source_file=self.samples_path.name,
                                    source_path=str(self.samples_path),
                                    source_collection="cti_realm_benchmark",
                                    source_record_id=task_id,
                                    source_file_hash=samples_hash,
                                    source_record_hash=sample_rec_hash,
                                    loader_module="CTIRealmGraphLoader",
                                    extracted_at=extracted_at,
                                    is_deterministic=True,
                                ),
                            )
                        )
                        stat_related_edges += 1

                # C. Process Telemetry Data Sources
                ground_truth = sample.get("ground_truth", {})
                data_sources = ground_truth.get("data_sources", [])
                tel_evs = [e for e in task_evs if e.get("evidence_type") == "telemetry"]

                for ds_name in data_sources:
                    ds_clean = str(ds_name).strip()
                    ds_norm = ds_clean.lower()
                    tel_node_id = build_telemetry_node_id(ds_norm)

                    if tel_node_id not in nodes_by_id:
                        nodes_by_id[tel_node_id] = TelemetrySourceNode(
                            node_id=tel_node_id,
                            source_name=ds_clean,
                            normalized_name=ds_norm,
                        )

                    # Scenario -> REQUIRES_TELEMETRY -> TelemetrySourceNode
                    req_edge_id = generate_deterministic_edge_id(
                        scenario_node_id, RelationType.REQUIRES_TELEMETRY, tel_node_id
                    )
                    add_edge_if_unique(
                        KGEdge(
                            edge_id=req_edge_id,
                            source_id=scenario_node_id,
                            target_id=tel_node_id,
                            relation_type=RelationType.REQUIRES_TELEMETRY,
                            confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                            confidence=1.0,
                            graph_scope=GraphScope.EVALUATION_ONLY,
                            provenance=EdgeProvenance(
                                source_file=self.samples_path.name,
                                source_path=str(self.samples_path),
                                source_collection="cti_realm_benchmark",
                                source_record_id=task_id,
                                source_file_hash=samples_hash,
                                source_record_hash=sample_rec_hash,
                                loader_module="CTIRealmGraphLoader",
                                extracted_at=extracted_at,
                                is_deterministic=True,
                            ),
                        )
                    )
                    stat_telemetry_req_edges += 1

                    # Match telemetry evidence records: STRICT EXACT MATCH ONLY (No Fallback)
                    matching_tel_evs = [
                        e for e in tel_evs
                        if str(e.get("raw_value", "")).strip().lower() == ds_norm
                        or str(e.get("normalized_value", "")).strip().lower() == ds_norm
                    ]

                    if not matching_tel_evs:
                        skipped_missing_evidence.append({
                            "task_id": task_id,
                            "missing_type": "telemetry",
                            "expected_source": ds_clean,
                        })

                    for tel_ev in matching_tel_evs:
                        ev_id = tel_ev["evidence_id"]
                        ev_node_id = build_evidence_node_id(ev_id)
                        if ev_node_id not in nodes_by_id:
                            nodes_by_id[ev_node_id] = EvidenceNode(
                                node_id=ev_node_id,
                                evidence_id=ev_id,
                                evidence_role=tel_ev.get("evidence_role", "benchmark_ground_truth"),
                                evidence_type=tel_ev.get("evidence_type", "telemetry"),
                                raw_value=tel_ev.get("raw_value", ""),
                                normalized_value=tel_ev.get("normalized_value", ""),
                                context=tel_ev.get("context", ""),
                                quality_flags=tel_ev.get("quality_flags", []),
                                source_record_id=task_id,
                                provenance=tel_ev.get("provenance"),
                            )

                        # Scenario -> REQUIRES_TELEMETRY_EVIDENCE -> Evidence
                        req_ev_edge_id = generate_deterministic_edge_id(
                            scenario_node_id, RelationType.REQUIRES_TELEMETRY_EVIDENCE, ev_node_id
                        )
                        add_edge_if_unique(
                            KGEdge(
                                edge_id=req_ev_edge_id,
                                source_id=scenario_node_id,
                                target_id=ev_node_id,
                                relation_type=RelationType.REQUIRES_TELEMETRY_EVIDENCE,
                                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                                confidence=1.0,
                                graph_scope=GraphScope.EVALUATION_ONLY,
                                provenance=EdgeProvenance(
                                    source_file=self.samples_path.name,
                                    source_path=str(self.samples_path),
                                    source_collection="cti_realm_benchmark",
                                    source_record_id=task_id,
                                    source_file_hash=samples_hash,
                                    source_record_hash=sample_rec_hash,
                                    loader_module="CTIRealmGraphLoader",
                                    extracted_at=extracted_at,
                                    is_deterministic=True,
                                ),
                            )
                        )
                        stat_telemetry_ev_edges += 1

                        # Evidence -> RELATED_TO_SCENARIO -> Scenario
                        rel_edge_id = generate_deterministic_edge_id(
                            ev_node_id, RelationType.RELATED_TO_SCENARIO, scenario_node_id
                        )
                        add_edge_if_unique(
                            KGEdge(
                                edge_id=rel_edge_id,
                                source_id=ev_node_id,
                                target_id=scenario_node_id,
                                relation_type=RelationType.RELATED_TO_SCENARIO,
                                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                                confidence=1.0,
                                graph_scope=GraphScope.EVALUATION_ONLY,
                                provenance=EdgeProvenance(
                                    source_file=self.samples_path.name,
                                    source_path=str(self.samples_path),
                                    source_collection="cti_realm_benchmark",
                                    source_record_id=task_id,
                                    source_file_hash=samples_hash,
                                    source_record_hash=sample_rec_hash,
                                    loader_module="CTIRealmGraphLoader",
                                    extracted_at=extracted_at,
                                    is_deterministic=True,
                                ),
                            )
                        )
                        stat_related_edges += 1

                        # Evidence -> GROUNDED_IN_TELEMETRY -> TelemetrySourceNode
                        ground_edge_id = generate_deterministic_edge_id(
                            ev_node_id, RelationType.GROUNDED_IN_TELEMETRY, tel_node_id
                        )
                        add_edge_if_unique(
                            KGEdge(
                                edge_id=ground_edge_id,
                                source_id=ev_node_id,
                                target_id=tel_node_id,
                                relation_type=RelationType.GROUNDED_IN_TELEMETRY,
                                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                                confidence=1.0,
                                graph_scope=GraphScope.EVALUATION_ONLY,
                                provenance=EdgeProvenance(
                                    source_file=self.samples_path.name,
                                    source_path=str(self.samples_path),
                                    source_collection="cti_realm_benchmark",
                                    source_record_id=task_id,
                                    source_file_hash=samples_hash,
                                    source_record_hash=sample_rec_hash,
                                    loader_module="CTIRealmGraphLoader",
                                    extracted_at=extracted_at,
                                    is_deterministic=True,
                                ),
                            )
                        )
                        stat_grounded_telemetry_edges += 1

                # D. Process MITRE ATT&CK Techniques: STRICT EXACT MATCH ONLY (No Fallback)
                mitre_techniques = ground_truth.get("mitre_techniques", [])
                tech_evs = [e for e in task_evs if e.get("evidence_type") == "attack_mapping"]

                for tech_code in mitre_techniques:
                    tech_clean = str(tech_code).strip().upper()

                    matching_tech_evs = [
                        e for e in tech_evs
                        if str(e.get("raw_value", "")).strip().upper() == tech_clean
                        or str(e.get("normalized_value", "")).strip().upper() == tech_clean
                    ]

                    if not matching_tech_evs:
                        skipped_missing_evidence.append({
                            "task_id": task_id,
                            "missing_type": "attack_mapping",
                            "expected_technique": tech_clean,
                        })

                    for tech_ev in matching_tech_evs:
                        ev_id = tech_ev["evidence_id"]
                        ev_node_id = build_evidence_node_id(ev_id)
                        if ev_node_id not in nodes_by_id:
                            nodes_by_id[ev_node_id] = EvidenceNode(
                                node_id=ev_node_id,
                                evidence_id=ev_id,
                                evidence_role=tech_ev.get("evidence_role", "benchmark_ground_truth"),
                                evidence_type=tech_ev.get("evidence_type", "attack_mapping"),
                                raw_value=tech_ev.get("raw_value", ""),
                                normalized_value=tech_ev.get("normalized_value", ""),
                                context=tech_ev.get("context", ""),
                                quality_flags=tech_ev.get("quality_flags", []),
                                source_record_id=task_id,
                                provenance=tech_ev.get("provenance"),
                            )

                        # Scenario -> MAPS_TO_TECHNIQUE_EVIDENCE -> Evidence
                        map_ev_edge_id = generate_deterministic_edge_id(
                            scenario_node_id, RelationType.MAPS_TO_TECHNIQUE_EVIDENCE, ev_node_id
                        )
                        add_edge_if_unique(
                            KGEdge(
                                edge_id=map_ev_edge_id,
                                source_id=scenario_node_id,
                                target_id=ev_node_id,
                                relation_type=RelationType.MAPS_TO_TECHNIQUE_EVIDENCE,
                                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                                confidence=1.0,
                                graph_scope=GraphScope.EVALUATION_ONLY,
                                provenance=EdgeProvenance(
                                    source_file=self.samples_path.name,
                                    source_path=str(self.samples_path),
                                    source_collection="cti_realm_benchmark",
                                    source_record_id=task_id,
                                    source_file_hash=samples_hash,
                                    source_record_hash=sample_rec_hash,
                                    loader_module="CTIRealmGraphLoader",
                                    extracted_at=extracted_at,
                                    is_deterministic=True,
                                ),
                            )
                        )
                        stat_technique_ev_edges += 1

                        # Evidence -> RELATED_TO_SCENARIO -> Scenario
                        rel_edge_id = generate_deterministic_edge_id(
                            ev_node_id, RelationType.RELATED_TO_SCENARIO, scenario_node_id
                        )
                        add_edge_if_unique(
                            KGEdge(
                                edge_id=rel_edge_id,
                                source_id=ev_node_id,
                                target_id=scenario_node_id,
                                relation_type=RelationType.RELATED_TO_SCENARIO,
                                confidence_tier=EdgeConfidenceTier.DETERMINISTIC,
                                confidence=1.0,
                                graph_scope=GraphScope.EVALUATION_ONLY,
                                provenance=EdgeProvenance(
                                    source_file=self.samples_path.name,
                                    source_path=str(self.samples_path),
                                    source_collection="cti_realm_benchmark",
                                    source_record_id=task_id,
                                    source_file_hash=samples_hash,
                                    source_record_hash=sample_rec_hash,
                                    loader_module="CTIRealmGraphLoader",
                                    extracted_at=extracted_at,
                                    is_deterministic=True,
                                ),
                            )
                        )
                        stat_related_edges += 1

        stats = {
            "number_of_scenarios": stat_scenarios,
            "number_of_telemetry_requirements": stat_telemetry_req_edges,
            "number_of_telemetry_evidence_edges": stat_telemetry_ev_edges,
            "number_of_technique_mappings": stat_technique_ev_edges,
            "number_of_detection_objective_edges": stat_detection_edges,
            "number_of_related_evidence_edges": stat_related_edges,
            "number_of_grounded_telemetry_edges": stat_grounded_telemetry_edges,
            "number_of_semantic_technique_edges": stat_semantic_technique_edges,
            "total_nodes": len(nodes_by_id),
            "total_edges": len(edges),
            "skipped_missing_answers_count": len(skipped_missing_answers),
            "skipped_missing_evidence_count": len(skipped_missing_evidence),
            "skipped_missing_answers": skipped_missing_answers,
            "skipped_missing_evidence": skipped_missing_evidence,
        }

        return GraphLoaderResult(
            nodes=list(nodes_by_id.values()),
            edges=edges,
            stats=stats,
        )

