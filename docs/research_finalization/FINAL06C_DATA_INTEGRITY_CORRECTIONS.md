# FINAL06C Data Integrity Corrections

1. **Artifact Integrity Semantics (`e2_research_service.py`):**
   - `task03j_e2_manifest` (`TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`) is verified against `EXPECTED_E2_MANIFEST_SHA256` -> `VERIFIED_SHA256`.
   - `task05b_frozen_input_manifest` (`TASK05B_FROZEN_INPUT_MANIFEST.json`) is verified against `TASK05B_EXECUTION_INTEGRITY.json["expected_manifest_sha256"]` -> `VERIFIED_SHA256`.
   - All CSV/JSON artifacts without an independent external expected SHA-256 are labeled `DIGEST_COMPUTED_ONLY` with `expected_sha256: null` (never `VERIFIED`).
   - Unsupported `integrity_status: "VERIFIED"` entries in `metric_provenance` were replaced with the actual source artifact's status (`VERIFIED_SHA256` or `DIGEST_COMPUTED_ONLY`).

2. **Cohort & Matrix Validation (`_validate_cohort_and_matrix`):**
   - Validates 80 unique `(case_id, config)` cells across `registry_80` and `semantic_80`, 16 unique cases (`15 POSITIVE_CASE`, `1 CONTROL_CASE`), 5 primary configs, 48 manifest LLM cells, 57 rows per config (`285` total) in `ledger_285`, consistent `case_role` joins, and zero duplicate `(config, event_uid)` entries.

3. **Metric Computation & Fallbacks:**
   - Removed hardcoded `positive_attack_total = 17`; derived from `final_label == "ATTACK"` in verified ledger rows and asserted `== 17`.
   - Computed `conditional_f1_pct` from unrounded `prec_raw` and `rec_raw` before final `round(..., 2)` (`M2_B` F1 reconciled to `73.68%`).
   - Removed BP-EGDG `.get(metric, 0.0)` fallbacks and frontend hardcoded fallbacks (`?? 32`, `?? 48`, `—%` -> `N/A`).

4. **Frontend Data Lifecycle (`stores/research.ts`) & Historical Test Harness (`aw08C03Research.spec.ts`):**
   - `loadE2Summary()` clears `e2Summary = null` on failure, sets `e2SummaryStatus` (`idle | loading | ready | unavailable | integrity_failed | stale`), validates payload structure, and drops out-of-order responses.
   - Mocked `caseService.getE2ResearchSummary` in `aw08C03Research.spec.ts` without disabling `NetworkGuard`, restoring 14/14 passing tests.
