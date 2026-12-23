# AW09-WP02A.5-A5.4 — Checkpoint D1: Fusion Consumer Preflight Report

Implemented in `TypedPredicateGroundingService.preflight_validate()` ([typed_predicate_grounding.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/typed_predicate_grounding.py)):

1. **D1.1 Epistemic & Semantic Guards:**
   - Rejects unknown/unrecognized `evidence_role` (`UNKNOWN_OR_INVALID_EVIDENCE_ROLE`) and missing `source` (`MISSING_SOURCE_PROVENANCE`).
   - Preserves `source_claim` as `SOURCE_CLAIM` and `reference_knowledge` as `REFERENCE_GUIDANCE` (never misclassified as `OBSERVED_INCIDENT`).
   - Blocks field mentions (`CommandLine is a label in the documentation.`), product-only mentions (`Sysmon is installed on the workstation.`), and negated detection guidance (`Do not detect this event using CommandLine.`).
2. **D1.2 Consumer Lineage Integrity:**
   - Verifies `ticket_id`, `title_sha256`, `body_sha256`, and `kg_projection` against `runtime_graph.stats`.
   - Consumes `rejected_observable_seeds` and `conflicted_abstained_node_ids`, blocking non-zero-hop expansion from rejected/conflicted seeds.
3. **D1.3 Canonical Evidence Consistency & Arm Isolation:**
   - Cross-checks `evidence_catalog`, `runtime_graph`, and `selected_records` for contradictory `raw_value`, `evidence_role`, `source`, or prohibited runtime flags.
   - Fails closed (`NO_KG_ARM_CONTAMINATION`) if the M2 (no-KG) arm carries `kg_projection != "disabled"` or `KG_ONLY` / `effective_graph_support` items.
