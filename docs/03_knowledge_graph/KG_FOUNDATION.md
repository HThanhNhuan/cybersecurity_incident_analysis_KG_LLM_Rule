# Knowledge Graph Foundations & Schema (KG-1 to KG-3.1)

This document describes the architectural foundation, typed schema, loaders, and scoped edge identity implemented across Phases KG-1 through KG-3.1.

---

## 1. Graph Foundation & Typed Schema (KG-1 / KG-1.1)

Implemented in `backend/graph/graph_schema.py` and `backend/graph/loaders/cti_realm_loader.py`, the Knowledge Graph foundation establishes a deterministic, typed property graph connecting security entities, benchmark scenarios, telemetry sources, and ATT&CK techniques without relying on heuristic inferences or vector approximations.

### 1.1 Node Types
- `BENCHMARK_SCENARIO`: Evaluated detection tasks (e.g., `aks_001` through `aks_050`).
- `EVIDENCE`: Unified evidence records (indicators, claims, analytics).
- `CANONICAL_ENTITY`: Resolved threat entities (threat actors, malware, tools, techniques).
- `TELEMETRY_SOURCE`: Physical telemetry tables (e.g., `AKSAudit`).
- `DETECTION_STRATEGY`: High-level detection concepts from MITRE ATT&CK.
- `ANALYTIC`: Concrete detection analytics (CAR rules, Sigma mappings).

### 1.2 Edge Relations & Strict Exact Matching
- `REQUIRES_TELEMETRY`: Links scenario to physical telemetry table.
- `GROUNDED_IN_TELEMETRY`: Telemetry requirement grounded in specific evidence.
- `MAPS_TO_TECHNIQUE_EVIDENCE`: Links scenario to ATT&CK technique evidence.
- `HAS_DETECTION_OBJECTIVE`: Links scenario to detection objective with deterministic SHA-256 answer-record provenance.
- Invariant: Matching requires exact indicator values and exact technique IDs; fuzzy fallbacks are strictly prohibited.

---

## 2. Canonical Entities & MITRE STIX Loader (KG-2 / KG-2.1)

Implemented in `backend/graph/loaders/canonical_entity_loader.py` and `backend/graph/loaders/mitre_stix_loader.py`:

- **Canonical Entities:** Ingests the 1,412 deterministic canonical entities from `canonical_entities_v1_2.json`, generating 3,398 `EVIDENCE_REFERS_TO` edges.
- **MITRE ATT&CK STIX 2.1:** Ingests 699 `DetectionStrategyNode` and 1,758 `AnalyticNode` instances, generating 3,336 baseline edges (`BELONGS_TO`, `SUBTECHNIQUE_OF`, `USES`, `DETECTS`, `HAS_ANALYTIC`).
- **Unresolved Reference Quarantine:** 17,822 dangling or unindexed STIX references are safely quarantined rather than failing ingestion.
- **Invariant Validation (`GraphValidator`):** Enforces 11 structural, ontological, and tier invariants (e.g. rejecting static scenario-to-scenario edges).

---

## 3. Scoped Logical Edge Identity & GraphScope (KG-3 / KG-3.1)

To prevent cross-scope collisions and ensure byte-for-byte serialization reproducibility:

### 3.1 Four-Tuple Logical Edge Identity
Every edge is uniquely identified by the 4-tuple:
$$(source\_id, relation\_type, target\_id, graph\_scope)$$
Computed via `generate_scoped_edge_id()`, producing a deterministic UUIDv5. Edges sharing endpoints across different scopes receive distinct, collision-free identifiers.

### 3.2 Graph Scope Classification
- **`GraphScope.OPERATIONAL`**: Traversable runtime observation and ticket evidence edges (`is_traversable = True`).
- **`GraphScope.REFERENCE`**: Traversable external taxonomy edges (MITRE ATT&CK STIX; `is_traversable = True`).
- **`GraphScope.EVALUATION_ONLY`**: Strictly non-traversable benchmark ground-truth evaluation labels (`is_traversable = False`).

### 3.3 Initial Unified Graph Baseline (KG-3.1)
- **Total Nodes:** 15,468
- **Total Scoped Logical Edges:** 7,318
  - `OPERATIONAL`: 2,841
  - `REFERENCE`: 3,799
  - `EVALUATION_ONLY`: 678
  - Traversable Context Edges: 6,640
- **Validation:** PASS (0 errors, 0 warnings).
- **Test Suite:** 70 passed across all KG test modules.

*(Note: While KG-3.1 enforced logical scope isolation, complete physical isolation into separate object graphs was subsequently executed in Phase KG-3.2).*

---

## 4. Cross-References

- Physical Graph Isolation: [KG_PHYSICAL_ISOLATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_PHYSICAL_ISOLATION.md)
- Topology Audit: [KG_TOPOLOGY_AUDIT.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_TOPOLOGY_AUDIT.md)
- Adaptive Reranking Baseline: [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)

