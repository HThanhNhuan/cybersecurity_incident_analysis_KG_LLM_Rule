# FINAL06D Targeted Corrections Report

## Status

`FINAL06D_UI_SCOPE_CLOSED_WITH_EXPLICIT_LIMITS`

## Targeted Corrections Completed (D1–D5)

1. **D1 — Shared Research Header (`frontend/src/components/research/aw08/ResearchHeader.vue`, `frontend/src/views/ResearchExperiment.vue`):**
   - Replaced historical C01-centric header descriptions with primary E2 research identity (`task03j_e2_brgdg_v1`), `RETAIN_E2_WITH_EXPLICIT_LIMITS`, `TASK05C DEFERRED`, and API-backed counts (`16 cases, 5 configs, 80 cells, 57 compiled rules, 285 SIED rows`) when `e2Summary` is loaded, while preserving C01/AW-08 metadata in the supporting archive.
2. **D2 — KG Paired Comparison Semantics (`E2KnowledgeGraphTab.vue`, `E2BaselinesAblationTab.vue`):**
   - Added explicit color-swatch legend (`FLAT_ONLY` `#8B7DD8`, `BOTH (Flat + Graph)` `#4F67D8`, `GRAPH_ONLY` `#16A34A`) to compiled predicate provenance.
   - Labeled TP/FP difference directions (`TP Diff (A − B, Cohort)` and `TP Diff (LLM − Det)`) and distinguished common both-succeeded `Identical DNF` comparisons from whole-cohort TP/FP sums, noting that aggregate differences do not imply causal KG-only gains.
   - Reconciled `M2_B` definition (`Constrained LLM selection (gpt-oss:20b) matched-input ablation baseline`) against `FINAL01_COMPARATIVE_RESULTS.md`.
3. **D3 — LLM Case Inspection Correctness (`E2LlmGroundingTab.vue`):**
   - Fixed root cause of `PUB_01` BITSAdmin showing `Behavioral: N/A`: `FrozenE2CaseDetail` stores the status at `behavioral_verification.behavioral_status` (`BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE`), not `behavioral_verification.status`.
   - Added monotonic `caseRequestSeq` race protection and cleared `caseDetail = null` on failed or superseded requests.
   - Distinguished missing (`null`/`undefined` → `N/A`) observations, requirements, candidates, and token counts from recorded `0` values.
4. **D4 — Metric Denominator Semantics (`backend/application/services/e2_research_service.py`):**
   - Validated that all 5 primary configurations share the exact same 57 `(event_uid, case_id, final_label)` identities in `FINAL01_285_EVENT_LEDGER.csv`.
   - Distinguished evaluation population (`SIED Determinate Events (36/57)`) from mathematical Conditional F1 denominator (`2*TP / (2*TP + FP + FN) = 22/28` for M3) in `metric_provenance`.
5. **D5 — Semantic Review & Confusion Matrix (`E2RuleEvaluationTab.vue`):**
   - Updated `Provisional Semantic Review (13 Compiled M3 Rules)` to display `3/13` FULL, `10/13` PARTIAL, `3/13` APPROPRIATE, `8/13` OVERLY_BROAD, and `2/13` OVERLY_NARROW, while keeping positive-cohort dimensions (`13/15, 10/15, 6/15, 3/15`) separate.
   - Updated the SIED 2×2 Confusion Matrix to the standard Benchmark Library layout (`Predicted Positive / Predicted Negative` columns; `Actual Positive` row = `TP | FN`, `Actual Negative` row = `FP | TN`).
