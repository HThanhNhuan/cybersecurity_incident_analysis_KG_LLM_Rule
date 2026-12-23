# AW09-WP02A.5-A5.2-R2 — Final Acceptance Gate Closure Report

- **Work Package:** `AW09-WP02A.5-A5.2-R2`
- **Status:** `AW09_WP02A5_A52_R2_FINAL_GATE_CLOSURE_READY_FOR_REVIEW`
- **Linker Version:** `a52_r2_behavioral_linker_v1`
- **Preserved Parameters:** `accept_threshold=0.24`, `ambiguity_margin=0.04`
- **Authorization Scope:** Offline implementation, verification, and diagnostic reconciliation only (`LIVE_AUTHORIZATION: NOT_GRANTED`, `DEFAULT_RUNTIME_PROJECTION: KG_V1`, `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`, `P03–P06: DEFERRED_NOT_AUTHORIZED`, `NEXT_WORK_PACKAGE: A5.3_NOT_AUTHORIZED`).

## 1. Summary of Targeted Corrections (`R2-F01`–`R2-F04`)

Only [behavioral_entity_linker.py](file:///c:/CT502H/thesis-cti/backend/tickets/enrichment/behavioral_entity_linker.py) and [test_wp02a5_a52_behavioral_entity_linking.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a5_a52_behavioral_entity_linking.py) were modified.

| Finding | Correction Implemented | Verification Artifact |
|---|---|---|
| **R2-F01** | Updated `_split_source_spans()` boundary regex to `(?:\r?\n+\|(?<=[!?])\s+\|\.(?=\s+\|$))`, preserving internal dots in executables, IPv4, domains, ATT&CK sub-technique IDs, and version strings while splitting sentences ending in numeric IDs (e.g. `Observed T1059.001. Correction: no execution occurred.`). Fixed fallback body-field provenance to label `raw_text` / `raw_content` accurately instead of falsely labeling them `description`. | [OBSERVATION_AND_CONTEXT_REGRESSION.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r2_final_gate_closure/OBSERVATION_AND_CONTEXT_REGRESSION.json) |
| **R2-F02** | Added `BENIGN_ACTION_OBJECT_RE` and expanded `INVENTORY_OR_NON_EXEC_RE` so analyst search/documentation/query/reference phrases (`The analyst executed a search for PowerShell documentation.`) are rejected (`INSUFFICIENT_BEHAVIORAL_SUPPORT`). Explicit ATT&CK references without observed behavior are preserved as `EXPLICIT_ATTACK_REFERENCE` rather than promoted. Enforced `relevant_object_or_target`, `platform_compatibility`, and `telemetry_compatibility` across all acceptance branches, defaulting `telemetry_compatibility` to `"UNKNOWN"` unless explicit ticket telemetry metadata is provided. | [OBSERVATION_AND_CONTEXT_REGRESSION.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r2_final_gate_closure/OBSERVATION_AND_CONTEXT_REGRESSION.json) |
| **R2-F03** | Closed the `enriched.grounded_evidence` bypass in `run_behavioral_linking_and_v2_traversal()`. Every observable and grounded evidence reference is gated by `observable_decisions` using type-appropriate boundary matching across all span occurrences, role checks (`SOURCE_CONTEXT` / `ATTACK_REFERENCE` excluded from indicator seeds), cross-occurrence conflict detection, null-span representation for ungrounded IOCs, and recursive prohibited-key checks on `enriched_ticket`. | [OBSERVABLE_SEED_ELIGIBILITY_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r2_final_gate_closure/OBSERVABLE_SEED_ELIGIBILITY_TRACE.json) |
| **R2-F04** | Replaced independent full-graph BFS reconstruction with `_reconcile_actual_evidence_paths(exp, ...)`, reconciling every discovered evidence item directly against `exp.seed_nodes`, `exp.traversed_edges`, `exp.discovered_evidence_ids`, and `exp.expansion_stats["evidence_path_metadata"]`. Unreconciled items are marked `INCOMPLETE` or `UNVERIFIED` with `contribution_eligible=False`. | [ACTUAL_TRAVERSAL_LINEAGE_RECONCILIATION.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r2_final_gate_closure/ACTUAL_TRAVERSAL_LINEAGE_RECONCILIATION.json) |

## 2. R1 vs R2 Lineage Reconciliation Summary

In R1, independent full-graph BFS reported graph-reachable paths (`225` for `P01` and `DEV-EXPLICIT-01`, `170` for `DEV-NL-01`, `29` for `DEV-NONSTIX-01`). In R2, `_reconcile_actual_evidence_paths()` reconciles strictly against actual traversal outputs:
- `P01`: `27` traversed edges, `9` discovered evidence IDs -> `9` verified actual evidence paths (`0` incomplete/unverified).
- `DEV-EXPLICIT-01`: `27` traversed edges, `9` discovered evidence IDs -> `9` verified actual evidence paths (`0` incomplete/unverified).
- `DEV-NL-01`: `28` traversed edges, `7` discovered evidence IDs -> `7` verified actual evidence paths (`0` incomplete/unverified).
- `DEV-NONSTIX-01`: `61` traversed edges, `12` discovered evidence IDs -> `12` verified actual evidence paths (`0` incomplete/unverified).
- `P02`: abstained (`NO_ACCEPTED_BEHAVIORAL_OR_OBSERVABLE_SEEDS`).

## 3. Supported Deterministic Scope & Remaining Limitations

- Deterministic rules handle explicit ATT&CK IDs, exact canonical entity/tool mentions with non-benign action-object context, boundary-checked observables, and TF-IDF behavioral overlap against active non-revoked STIX techniques (`accept_threshold=0.24`, `ambiguity_margin=0.04`).
- Unrestricted natural-language understanding (e.g., arbitrary syntactic dependency parsing or implicit multi-sentence coreference) is intentionally out of scope; insufficient or ambiguous behavioral support abstains cleanly.
