# AW09-WP02A.5-A5.2-R1 — Targeted Behavioral Linking Correctness and Evidence Lineage Correction Report

- **Work Package:** `AW09-WP02A.5-A5.2-R1`
- **Status:** `AW09_WP02A5_A52_R1_TARGETED_CORRECTION_READY_FOR_REVIEW`
- **Linker Version:** `a52_r1_behavioral_linker_v1`
- **Authorization Scope:** Offline implementation, verification, and diagnostic comparison only (`LIVE_AUTHORIZATION: NOT_GRANTED`, `DEFAULT_RUNTIME_PROJECTION: KG_V1`, `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`, `NEXT_WORK_PACKAGE: A5.3_NOT_AUTHORIZED`).

## 1. Executive Summary

All six targeted correctness and lineage findings (`F01`–`F06`) identified in `AW09-WP02A.5-A5.2` have been resolved in [behavioral_entity_linker.py](file:///c:/CT502H/thesis-cti/backend/tickets/enrichment/behavioral_entity_linker.py) and verified offline against KG V2 (`15,810` nodes, `13,987` edges) with zero external LLM calls, zero credential accesses, and zero modifications to KG V1 or historical evidence.

## 2. Finding-by-Finding Resolution Summary

| Finding | Summary of Fix | Verification Artifact |
|---|---|---|
| **F01** | `_split_source_spans(text, source_field=...)` segments `title` and `description` separately, preserving dotted identifiers (`powershell.exe`, IPv4, domains, `T1059.001`, versions) and exact `source[start:end] == span["text"]` offsets after whitespace trimming. | [OBSERVATION_SPAN_VERIFICATION.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r1_targeted_correction/OBSERVATION_SPAN_VERIFICATION.json) |
| **F02** | `EXACT_NAME_OR_ALIAS` requires observed action context and non-inventory text (`INSUFFICIENT_BEHAVIORAL_SUPPORT` for inventory/mention-only spans), and separates `OBSERVED_ENTITY_IDENTITY` (tools/software) from `INFERRED_ATTACK_HYPOTHESIS` (ATT&CK techniques). | [BEHAVIORAL_ACCEPTANCE_AND_CONFLICT_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r1_targeted_correction/BEHAVIORAL_ACCEPTANCE_AND_CONFLICT_TRACE.json) |
| **F03** | `_build_indexes()` indexes active non-revoked/non-deprecated STIX metadata directly from `enterprise-attack.json` (`stix_id`, `source_file`, `source_record_hash`) and attaches both `canonical_identity_provenance` and `authoritative_stix_provenance` to every ATT&CK candidate. | [AUTHORITATIVE_IDENTITY_PROVENANCE_VERIFICATION.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r1_targeted_correction/AUTHORITATIVE_IDENTITY_PROVENANCE_VERIFICATION.json) |
| **F04** | `_evaluate_context()` checks `observed_action`, `is_inventory_or_non_exec`, `relevant_object_or_target`, `platform_compatibility` (`"UNKNOWN"` if omitted, `False` on mismatch), `telemetry_compatibility` (`"UNKNOWN"` if omitted), `negated`, and `hypothetical`. Broad `attack_tactic` nodes are excluded from `CONTEXT_AWARE_BEHAVIORAL` competition so they do not suppress valid specific techniques (`T1547.001` in `DEV-NL-01`). | [BEHAVIORAL_ACCEPTANCE_AND_CONFLICT_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r1_targeted_correction/BEHAVIORAL_ACCEPTANCE_AND_CONFLICT_TRACE.json) |
| **F05** | Enforces `ENRICHED_TICKET_ID_MISMATCH`, span grounding for IOCs and raw observables (`IOC_NOT_GROUNDED_IN_TICKET_SPANS`), recursive forbidden-key scanning (`_scan_forbidden_keys_recursive`), and cross-span contradiction abstention (`CONFLICTING_OBSERVATION_ABSTAINED`). | [BEHAVIORAL_ACCEPTANCE_AND_CONFLICT_TRACE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r1_targeted_correction/BEHAVIORAL_ACCEPTANCE_AND_CONFLICT_TRACE.json) |
| **F06** | `run_behavioral_linking_and_v2_traversal()` separates requested/resolved/missing behavioral and observable seeds, records `actual_traversal_start_nodes` (with backward-compatible `actual_graph_seed_ids`), and traces bounded BFS evidence paths (`behavioral_seed_evidence_paths`, `observable_seed_evidence_paths`) with `edge_ids`, `relation_types`, `traversal_directions`, `hop_count`, `graph_scopes`, `source_record_ids`, and `source_record_hashes`. | [KG_V2_RESOLVED_SEED_AND_EVIDENCE_PATH_LINEAGE.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a5/a52_r1_targeted_correction/KG_V2_RESOLVED_SEED_AND_EVIDENCE_PATH_LINEAGE.json) |

## 3. Key Diagnostic Outcomes

- `DEV-EXPLICIT-01`: `entity:attack_technique:T1059.001` -> `27` traversed edges, `9` discovered evidence IDs, `225` bounded behavioral seed evidence paths.
- `DEV-NL-01`: `entity:attack_technique:T1547.001` -> `28` traversed edges, `7` discovered evidence IDs, `170` bounded behavioral seed evidence paths.
- `DEV-NONSTIX-01`: `entity:tool:S0002` -> `61` traversed edges, `12` discovered evidence IDs, `29` bounded behavioral seed evidence paths.
- `P01` (`TICKET-LIVE-E2E-005`): `entity:attack_technique:T1059.001` -> `27` traversed edges, `9` discovered evidence IDs, `225` bounded behavioral seed evidence paths.
- `P02` (`TICKET-DS-003`): abstained cleanly (`empty_or_failed_traversal_reason: NO_ACCEPTED_BEHAVIORAL_OR_OBSERVABLE_SEEDS`).
- Negative & R1 controls (`DEV-AMBIG-01`, `DEV-GENERIC-01`, `DEV-NEG-01`, `DEV-HYP-01`, `DEV-BENIGN-01`, `DEV-INVALID-01`, `DEV-F02-INV`, `DEV-F04-LINUX`, `DEV-F05-CONTRA`, `DEV-F05-IOC`): all abstained (`0` accepted seeds).
- `DEV-F05-MIXED`: negated `T1059.001` rejected; distinct positive `T1547.001` accepted (`28` edges, `7` evidence IDs).
