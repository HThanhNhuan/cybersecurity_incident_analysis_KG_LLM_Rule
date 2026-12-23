# AW09-WP02A.5-A5.1 — KG V2 Projection Contract

## 1. Versioned Isolation & Default Runtime Preservation

- **Default Runtime Projection (Unchanged):** `RuntimeGraphLoader.DEFAULT_RUNTIME_DIR_REL = "outputs/kg_v1_runtime"` (`KG_V1`).
- **Explicit Isolated KG V2 Entrypoints:**
  - `RuntimeGraphLoader.load_v2_runtime_graph(...)` (`outputs/kg_v2_runtime`)
  - `RuntimeGraphLoader.load_v2_graph_service(...)`
  - `KnowledgeGraphBuilder(projection_version="v2", deterministic_timestamp="2026-10-09T00:00:00+00:00")`
  - CLI builder: `backend/graph/build_kg_v2_runtime.py`
- **Historical & Baseline Preservation:** `outputs/kg_v1_runtime/` remains byte-identical; default `KnowledgeGraphBuilder()` (`projection_version="v1"`) is unchanged.

## 2. Three-Tier Entity & Identity Distinction

1. **Deterministically resolved operational entities (`CanonicalEntityLoader`):** Preserved as-is (`resolution_strength = "DETERMINISTIC"`), except misclassified `entity:threat_actor:t1041` is isolated from V2 runtime without altering `outputs/v1_2_comparison/canonical_entities_v1_2.json`.
2. **Authoritative STIX reference entities (`MITREAttackSTIXLoader` `v2`):** Active (non-revoked, non-deprecated) `attack-pattern`, `x-mitre-tactic`, and `x-mitre-data-component` objects materialized with `GraphScope.REFERENCE`, exact STIX ID, and validated `external_id`.
3. **Strong / unresolved entity-resolution candidates:** Remain excluded (`canonical_include_strong = False`); never promoted to verified entities.

## 3. Schema & Relationship Contract

- `backend/graph/validation/graph_validator.py:57-60`: `RelationType.EVIDENCE_REFERS_TO` targets `{NodeType.CANONICAL_ENTITY, NodeType.DETECTION_STRATEGY, NodeType.ANALYTIC, NodeType.TELEMETRY_SOURCE}`.
- `EVIDENCE_REFERS_TO` for `mitre_attack` evidence requires **exact** `provenance["source_record_id"]` (STIX ID) and `normalized_value` (`external_id`) verification; no textual similarity matching is permitted.
- `EVIDENCE_REFERS_TO` denotes document reference identity, **not** proof that a technique occurred in an incident.

## 4. Anti-Leakage & Physical Isolation Contract

- Physical on-disk isolation in `outputs/kg_v2_runtime/`: `0` `benchmark_ground_truth` evidence nodes, `0` `BenchmarkScenarioNode`s, `0` `EVALUATION_ONLY` edges, `0` dangling endpoints.
