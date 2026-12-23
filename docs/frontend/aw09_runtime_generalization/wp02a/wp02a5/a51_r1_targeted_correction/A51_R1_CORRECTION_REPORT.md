# AW09-WP02A.5-A5.1-R1 — Targeted KG V2 Semantic Integrity & Isolation Correction Report

## 1. Summary of Resolved Findings (F01–F06)

- **F01 — Semantic alias correctness (`backend/graph/loaders/mitre_stix_loader.py`):**
  Removed `x_mitre_platforms` from `CanonicalEntityNode.aliases`. Active techniques store `[ext_id]` (+ legitimate STIX `aliases` if present) in `aliases`, and store `platforms` in `metadata["platforms"]`.
- **F02 — Active STIX identity & relationship integrity (`mitre_stix_loader.py`, `knowledge_graph_builder.py`):**
  Revoked/deprecated STIX objects AND relationships are skipped before building the active-only `stix_by_id` index. Existing V1 `attack_technique:*`/`attack_tactic:*` canonical keys absent from active STIX are quarantined from V2 without mutating `canonical_entities_v1_2.json`, alongside `entity:threat_actor:t1041`, while non-STIX operational canonical entities are preserved.
- **F03 — Source relationship provenance (`mitre_stix_loader.py`):**
  V2 `EVIDENCE_REFERS_TO` requires both non-empty `source_record_id` (STIX ID) and `normalized_value` (`external_id`) matching the active STIX object; `source_record_hash` is computed from the actual declared STIX object, while `derived_relationship_hash`, `evidence_id`, `evidence_source_record_hash`, and `evidence_source_file` are preserved in `edge.metadata`.
- **F04 — Runtime isolation consistency (`knowledge_graph_builder.py`):**
  Extracted `_isolate_v2_runtime_graph()` and invoked it consistently across both `build_runtime_graph()` and `build_runtime_and_evaluation()`, stripping `benchmark_ground_truth` nodes/edges and sanitizing canonical node metadata/aliases while preserving `EvaluationLabelStore` and legitimate `cti_realm` records.
- **F05 — Graph statistics consistency (`knowledge_graph_builder.py`, `build_kg_v2_runtime.py`):**
  Recomputed post-filter `total_nodes`, `total_edges`, `operational_edges`, `reference_edges`, `counts_by_node_type`, and `counts_by_relation` from final runtime nodes and edges; verified manifest-to-JSONL consistency (`15,810` nodes, `13,987` edges).
- **F06 — Protected output directory guard (`build_kg_v2_runtime.py`):**
  Added `validate_v2_output_dir()` rejecting `outputs/kg_v1_runtime`, `outputs/kg_eval_labels`, `outputs/retrieval_v1`, `outputs/v1_2_comparison`, `datasets`, `wp02a4`, and all descendants before any filesystem writes.
