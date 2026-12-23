# AW09-WP02A.3-B0 — Runtime-Safe Retrieval, Entity & KG Projection Design (`B0-T05`)

**Companion Data:** [wp02a3_b0_kg_and_retrieval_leakage_audit.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/wp02a3_b0_kg_and_retrieval_leakage_audit.json)  
**Constraint:** **ZERO mutations to `outputs/retrieval_v1/`, `outputs/kg_v1/`, `outputs/kg_v1_runtime/`, `outputs/kg_strong_eval/`, `outputs/canonical_entities*.json`.** All isolation in `B1` MUST operate as fail-closed **in-memory runtime projection filters** at load/index time.

---

## 1. Exact Contamination Topology Established by Direct Inspection

| Artifact / Runtime Component | Total Items | `benchmark_ground_truth` / Eval Items | Incident Edges / Leakage Behavior |
|---|---|---|---|
| `outputs/retrieval_v1/evidence_catalog_cache.json` | `11,539` records | **`218`** (`attack_mapping=94`, `telemetry=74`, `detection=50`, `source=cti_realm`) | All `218` loaded unfiltered by `EvidenceCatalogService.load_evidence_records()` |
| `outputs/canonical_entities.json` | `4,195` entities | **`39`** entities reference `bgt` IDs inside `source_evidence_ids` (`0` ONLY-BGT) | E.g., `attack_technique:T1098` (`9/18`), `T1078` (`8/10`), `T1053` (`4/17`), `T1105` (`3/6`) |
| `outputs/v1_2_comparison/canonical_entities_v1_2.json` | `3,713` entities | **`39`** entities reference `bgt` IDs inside `source_evidence_ids` (`0` ONLY-BGT) | Loaded directly by `EvidenceCatalogService.load_canonical_entities()` |
| `outputs/kg_v1/` (full historical KG) | `15,468` nodes, `7,318` edges | `50` `benchmark_scenario` nodes, `218` `bgt` nodes, `678` `EVALUATION_ONLY` edges | Archived full build (protected) |
| `outputs/kg_v1_runtime/` | `15,418` nodes, `6,640` edges | `0` `benchmark_scenario` nodes, `0` `EVALUATION_ONLY` edges, **`218` `bgt` `EvidenceNode`s** | `0` edges touch the `218` `bgt` nodes; however `GraphExpansionService` sets `physically_isolated_runtime_graph=False` because `benchmark_gt_evidence_nodes_in_graph == 218` |
| `outputs/kg_strong_eval/runtime_strong/` | `15,453` nodes, `6,830` edges | `0` `benchmark_scenario` nodes, `0` `EVALUATION_ONLY` edges, **`218` `bgt` `EvidenceNode`s** | Same `218` orphaned `bgt` `EvidenceNode`s |
| **Stage 4 `RetrievalRuntimeLoader` -> `HybridRetrievalService`** | `11,539` indexed | **`218` indexed (`0` filtered)** | **ACTIVE LEAKAGE:** `q1` (`"Detection objective prompt for linux_060"`) returned **5/10** BGT hits (`ranks 2,3,4,7,10`); `q2` (`"linux_060 DeviceProcessEvents T1059"`) returned **7/10** BGT hits (`ranks 2–8`), with `RetrievalResult.evidence_role=None` |
| **Stage 5 `GraphExpansionService`** | `15,418` nodes | `218` BGT nodes (`0` edges) | Returns `seed_nodes_count=0`, `blocked_evaluation_only=1` when fed a BGT seed, `physically_isolated_runtime_graph=False` |
| **Stage 6 `EvidenceFusionService`** | `pool` -> `bundle` | Filters BGT via `evidence_catalog` lookup | Excludes all 5 `q1` BGT hits into `excluded_candidates` (`EVALUATION_SCOPE_BLOCKED`), **shrinking final bundle from 10 to 5** (`50%` Stage 4 slot waste) |
| **Stage 7 `DetectionContextAssembler`** | Context items | Filters `benchmark_ground_truth` & fails closed if `benchmark_ground_truth_present=True` | Defense-in-depth holds |
| **ST-2 `RuntimeEvidenceIndex`** | `11,321` safe records | **`0`** BGT records | Already excludes `benchmark_ground_truth` (`runtime_evidence_index_excluded_bgt=True`) |

---

## 2. Why Stage 4 Leakage & Orphaned Nodes Still Matter Scientifically

1. **Retrieval Capacity Theft (Rank Pollution):** In `q1`, `50%` (`5/10`) and in `q2`, `70%` (`7/10`) of Stage 4 `top_k=10` slots are consumed by `benchmark_ground_truth` records before Stage 6 discards them, suppressing real operational CTI-REALM/DigitalSide/MITRE ATT&CK evidence in downstream fusion and reducing effective context recall.
2. **Direct Stage 4 Bypass Risk:** Any caller inspecting `HybridRetrievalService.retrieve()` directly (e.g., search endpoints or ablation harnesses) receives raw detection-objective prompts (`"Write a detection rule to detect system information reconnaissance..."`) and answer ATT&CK mappings with `evidence_role=None`.
3. **Graph Quarantine Flag Degradation:** Because `RuntimeGraphLoader` only drops `NodeType.BENCHMARK_SCENARIO` nodes and `GraphScope.EVALUATION_ONLY` edges (`runtime_graph_loader.py`), those `218` `benchmark_ground_truth` `EvidenceNode`s remain inside `RuntimeKnowledgeGraph.nodes`, causing `GraphExpansionService` to report `physically_isolated_runtime_graph: False` and trigger `INELIGIBLE_...` / `SCENARIO_QUARANTINE_ENFORCED` instead of clean `PHYSICALLY_ISOLATED_RUNTIME_GRAPH`.

---

## 3. Runtime-Safe Projection Architecture for `WP02A.3-B1` (Zero Disk Mutation)

### 3.1 `RetrievalRuntimeLoader` (`backend/application/integration/retrieval_runtime_loader.py`)

- When loading `EvidenceCatalogService.load_evidence_records()` for runtime retrieval:
  1. Filter out every record where `_is_prohibited_bgt_record(rec)` is `True` (`evidence_role == "benchmark_ground_truth"` OR `"benchmark_ground_truth_label" in quality_flags` OR `source_collection == "benchmark"` / scenario ground-truth origin metadata).
  2. Strip prohibited `bgt` `evidence_id`s from canonical-entity mappings (`evidence_to_canonical_map` and per-entity `source_evidence_ids`) in memory, dropping any canonical entity only if zero runtime-safe evidence/analytic references remain.
  3. Build `ExactMatchRetriever`, `BM25Retriever`, and `DenseRetriever` exclusively over the filtered **`11,321`** safe records (Note: for `DenseRetriever`, either slice precomputed embeddings aligned to kept indices if index-mapped safely without re-encoding via network, OR assert index alignment between `evidence_catalog_cache.json` and `dense_cache.npz` cleanly! Wait — verify `dense_cache.npz` storage format first in `B1` so masked vector slicing requires **zero external HuggingFace calls** in offline isolation!).
  4. Record explicit runtime metadata: `raw_catalog_count=11539`, `excluded_benchmark_ground_truth_count=218`, `runtime_indexed_count=11321`, `runtime_projection_verified=True`.

### 3.2 `HybridRetrievalService` (`backend/services/hybrid_retrieval_service.py`)

- Add an optional `enforce_runtime_isolation: bool = True` defense-in-depth filter inside `retrieve()` / retriever outputs rejecting any record whose `evidence_role` or `quality_flags` indicates `benchmark_ground_truth`, raising or recording an isolation counter if one ever slips through.

### 3.3 `RuntimeGraphLoader` (`backend/application/integration/runtime_graph_loader.py`)

- Extend the in-memory runtime projection filter during `runtime_nodes.jsonl` / `runtime_edges.jsonl` load:
  1. Skip ALL `EvidenceNode`s where `evidence_role == "benchmark_ground_truth"` (`218` nodes), alongside `NodeType.BENCHMARK_SCENARIO`.
  2. Skip or fail closed on any edge whose `source_id` or `target_id` is in `excluded_bgt_node_ids`, or whose `source_evidence_ids` in canonical-entity metadata only came from BGT (keep operational/reference canonical entities intact while stripping any BGT-only source IDs in memory).
  3. Record both raw disk stats (`15,418` nodes loaded) and projected runtime graph stats (`15,200` safe nodes, `218` BGT evidence nodes projected out, `0` `EVALUATION_ONLY` edges), yielding **`physically_isolated_runtime_graph == True`** in `GraphExpansionService` WITHOUT modifying a single byte of `outputs/kg_v1_runtime/`!
