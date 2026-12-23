# TASK 03J-C — Offline Recoverability & Limitations

- **Additional LLM Inference Executed**: `0`
- **Full Audit CSVs**: [TASK03J_C_37_RESPONSE_CONTRACT_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_c_contract_failure_recovery/TASK03J_C_37_RESPONSE_CONTRACT_AUDIT.csv) and [TASK03J_C_48_CELL_RECOVERABILITY_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_c_contract_failure_recovery/TASK03J_C_48_CELL_RECOVERABILITY_MATRIX.csv)

## Recoverability Breakdown

- **37 Unique Responses**:
  - `FULLY_RECOVERABLE_WITH_GENERATED_OBJECTIVE`: **0**
  - `STRUCTURALLY_GROUNDABLE_BUT_MISSING_OBJECTIVE`: **33** (valid authorized `predicate_groups` that pass independent C0 grounding diagnostic, but lack a model-generated `detection_objective` / full BRG-DG contract fields)
  - `UNRECOVERABLE_OFFLINE`: **4** (`3 EMPTY_PREDICATE_GROUPS` + `1` with `detection_objective` present where `abstain`/C0 fails)
- **48 Total Cells**:
  - `FULLY_RECOVERABLE_WITH_GENERATED_OBJECTIVE`: **0**
  - `STRUCTURALLY_GROUNDABLE_BUT_MISSING_OBJECTIVE`: **35** (33 unique + 2 identical-batch reuses)
  - `UNRECOVERABLE_OFFLINE`: **4**
  - `DETERMINISTIC_PREFLIGHT_ABSTENTION`: **9**

## Scientific Boundary

Substituting the original ticket description for the missing `detection_objective`, inventing requirements/mappings, or using raw thinking as a structured decision is scientifically invalid and prohibited. Therefore, **0** decisions are fully recoverable offline as BRG-DG outputs; the 35 `STRUCTURALLY_GROUNDABLE_BUT_MISSING_OBJECTIVE` cells reflect only a technical C0 grounding diagnostic on `predicate_groups` alone, distinct from first-pass coverage (`0/15`).
