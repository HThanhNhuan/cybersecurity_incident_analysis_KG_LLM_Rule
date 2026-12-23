# Task 04A / Task 04B Deterministic Baseline Workstream Freeze Record

- **Freeze Timestamp:** `2026-12-08T11:25:20+07:00`
- **Workstream Status:** `FROZEN_PENDING_E2_BATCHES_03_04`
- **Additional LLM Inference Executed:** `0`

## 1. Frozen Artifact Bindings (SHA-256)
- `docs/research_refinement/task04a_deterministic_baseline/TASK04A_EXECUTION_MANIFEST.json`: `e525e4283307975a0806de8d698259f14391ef88103573ac17fc0d18ac5eff08`
- `docs/research_refinement/task04a_deterministic_baseline/TASK04A_REVIEW_PACKAGE.zip`: `abcf7c5523f48da3c63fb2af2261bba28e51cb872e81c51f1e094f9f38d26d41`
- `docs/research_refinement/task04b_deterministic_reconciliation/TASK04B_CORRECTED_METRICS.json`: `5bc173ad2faef7cca66bf2e1f82059ffad8f4bd75e0cc6fa754bfd3da9cab476`
- `docs/research_refinement/task04b_deterministic_reconciliation/TASK04B_REVIEW_PACKAGE.zip`: `9488bd9b927a9efca6b3ac00b5abfd0464c502aa3114426b977f680201ac929a`
- Preserved E2 Closure Manifest (`docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`): `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`

## 2. Accepted Reconciled Baseline Results (Task 04B)
- **Original Task 04A decisions & compiled rules preserved unmodified:** `12/16` compiled & pySigma-valid per config (`24/32`), `3/16` abstained (`pub_04`, `syn_06`, `syn_08`), `1/16` behavioral rejected (`syn_07`).
- **SIED V1 Conditional Detection (per config `D-A` and `D-G`):** `EVALUATED = 32`, `NO_RULE_AVAILABLE = 12`, `SKIPPED = 8`, `UNKNOWN_LABEL = 2`, `NEGATIVE_CONTROL = 2`, `INDETERMINATE = 1` (`57` total; `114` overall); `TP = 11`, `FP = 2`, `TN = 17`, `FN = 2`; Conditional Precision = `84.6154%`, Recall = `84.6154%`, F1 = `84.6154%`, FPR = `10.5263%`; End-to-End Attack Recall = `11/17 = 64.7059%`.
- **Benign Robustness (per config):** `FP = 3`, `TN = 5`, `FPR = 37.5%` (combined `FP = 6`, `TN = 10`).
- **KG Provenance & Rule Equivalence:** `36` selected vs. `34` compiled predicates per config (`D-A`: `36` `FLAT_ONLY`; `D-G`: `25` `FLAT_ONLY`, `11` `BOTH`, `0` `GRAPH_ONLY`); `8` `EQUIVALENT_RULE_DIFFERENT_PROVENANCE`, `4` `IDENTICAL_RULE_SEMANTICS_SAME_PROVENANCE`, `4` `BOTH_UNCOMPILED_OR_ABSTAINED`.

## 3. Provisional & Documented Limitations
- **Semantic Classifications:** Provisional (`RETROSPECTIVE_SEMANTIC_REVIEW`, `researcher_acceptance = PENDING_RESEARCHER_REVIEW` in `TASK04B_SEMANTIC_ALIGNMENT_AUDIT.csv`).
- **Confirmed Limitations Documented (Not Modified):**
  - **P53 (`TASK04B_SELECTOR_POLICY_CONSISTENCY.md`):** Unused `branch_local_reqs`, empty `branch_local_required_claims` / `alternative_claim_groups`, non-abstaining `unresolved_reqs`, absent cross-observation branch deduplication, coarse `time.monotonic()` timer.
  - **P54 (`TASK04B_SYN07_ROOT_CAUSE.md`):** Greedy Windows path tokenization in `extract_indicator_tokens_v4` merging `\Start Menu\Programs\Startup\ and powershell.exe`.
- **No Task 04C Implemented:** No baseline optimization against observed evaluation outcomes was performed.

## 4. Next Gate
Workstream stopped pending researcher completion of E2 Batches 03 and 04.
