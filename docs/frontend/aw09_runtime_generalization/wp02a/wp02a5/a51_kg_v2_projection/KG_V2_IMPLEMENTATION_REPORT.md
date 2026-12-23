# AW09-WP02A.5-A5.1 — Authoritative KG V2 Implementation Report

## 1. Implemented Changes (A5.1 Scope Only)

- `backend/graph/validation/graph_validator.py`: Backward-compatible extension of `RELATION_TYPE_SAFETY_MATRIX[RelationType.EVIDENCE_REFERS_TO]` to allow `DetectionStrategyNode`, `AnalyticNode`, and `TelemetrySourceNode` targets alongside `CanonicalEntityNode`.
- `backend/graph/loaders/mitre_stix_loader.py`: Added `projection_version="v1"|"v2"` (`"v1"` default). In `"v2"`: skips revoked/deprecated STIX objects, materializes active STIX `attack-pattern` (`757` total techniques in V2 vs `200` in V1), `x-mitre-tactic` (`15` vs `6`), and `x-mitre-data-component` (`TelemetrySourceNode`), restores `HAS_ANALYTIC`, `DETECTS`, `BELONGS_TO`, `SUBTECHNIQUE_OF`, `USES`, and emits deterministic `EVIDENCE_REFERS_TO` edges via exact STIX ID + `external_id` verification.
- `backend/graph/knowledge_graph_builder.py`: Added `projection_version="v1"|"v2"` (`"v1"` default). In `"v2"`: isolates `entity:threat_actor:t1041` without mutating frozen `canonical_entities_v1_2.json`, passes `evidence_records` to `MITREAttackSTIXLoader`, and physically strips `benchmark_ground_truth` nodes & incident edges before serialization.
- `backend/application/integration/runtime_graph_loader.py`: Kept `DEFAULT_RUNTIME_DIR_REL = "outputs/kg_v1_runtime"`, added `V2_RUNTIME_DIR_REL = "outputs/kg_v2_runtime"`, `load_v2_runtime_graph()`, and `load_v2_graph_service()`.
- `backend/graph/build_kg_v2_runtime.py`: Isolated deterministic V2 builder/exporter generating `outputs/kg_v2_runtime/`.
- `tests/unit/test_wp02a5_a51_kg_v2_projection.py`: Offline V1/V2 isolation, trace, traversal, and determinism tests.

## 2. Quantitative Results (`KG_V1_V2_CONNECTIVITY_COMPARISON.json`)

- **Total Nodes / Edges:** V1 `15,200` / `6,640` -> V2 **`15,870` / `14,107`**.
- **MITRE Detection Evidence Isolation (`2,457` common records):** V1 **`100.0%` (`2,457` isolated)** -> V2 **`0.08%` (`2` isolated, `2,455` connected)** — meets `< 5%` target without fabricated edges.
- **MITRE Telemetry Evidence Isolation (`147` common records):** V1 **`100.0%` (`147` isolated)** -> V2 **`27.89%` (`41` isolated, `106` connected)**.
- **P02 Selected Evidence Connectivity:** `0/10` connected in V1 -> **`10/10` connected** in V2.
- **Physical & Runtime Isolation:** `0` `benchmark_ground_truth` nodes, `0` `EVALUATION_ONLY` edges, `0` dangling endpoints.

> **Scientific Scope Caveat:** Restored structural connectivity is a prerequisite diagnostic only and does **not** establish retrieval improvement, LLM grounding improvement, or detection effectiveness.
