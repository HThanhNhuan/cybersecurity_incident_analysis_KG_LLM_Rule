# Task 04B Accounting Correction Report (P50 & P51)

## 1. P50 — SIED V1 Confusion Matrix Reconciliation
Task 04A incorrectly collapsed non-`ATTACK` labels (`UNKNOWN`, `CONTROL_CASE`) into `BENIGN` and non-`MATCH` replay statuses (`SKIPPED`, `INDETERMINATE`, `NO_RULE_AVAILABLE`) into `NO_MATCH` (`TN`/`FN`).

Reconciling directly from frozen replay traces (`docs/research_refinement/task04a_deterministic_baseline/replay_traces/`) and `SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json` yields **exact agreement** with independent expectations per configuration (`D-A` and `D-G` identical):

| Ledger / Metric | Task 04A (Uncorrected) | Task 04B (Reconciled, per config) | Task 04B (Overall 114 rows) |
| --- | ---: | ---: | ---: |
| `EVALUATED` (`ATTACK`/`BENIGN` + `MATCH`/`NO_MATCH`, positive compiled) | 57 (conflated) | **32** | **64** |
| `NO_RULE_AVAILABLE` | 0 (counted as TN/FN) | **12** | **24** |
| `SKIPPED` | 0 (counted as TN/FN) | **8** | **16** |
| `UNKNOWN_LABEL` (determinate replay) | 0 (counted as TN/FP) | **2** | **4** |
| `NEGATIVE_CONTROL` (`syn_08`) | 0 (counted as TN) | **2** | **4** |
| `INDETERMINATE` | 0 (counted as TN/FN) | **1** | **2** |
| **Total Ledger Rows** | 57 | **57** | **114** |
| `TP` / `FP` / `TN` / `FN` | 11 / 3 / 37 / 6 | **11 / 2 / 17 / 2** | **22 / 4 / 34 / 4** |
| Conditional Precision | 78.57% (conflated) | **84.6154%** | **84.6154%** |
| Conditional Recall | 64.71% (conflated) | **84.6154%** | **84.6154%** |
| Conditional F1 | 70.97% (conflated) | **84.6154%** | **84.6154%** |
| Conditional FPR | 7.50% (conflated) | **10.5263%** | **10.5263%** |
| End-to-End Attack Recall (`TP / 17`) | 64.71% | **64.7059%** (`11/17`) | **64.7059%** (`22/34`) |

## 2. P51 — Benign Robustness Schema Correction
Task 04A read `benign_robustness_metrics.get("fp", 0)`, which returned `0` because the confusion matrix is nested under `benign_robustness_metrics["confusion_matrix"]`. Recomputing from `benign_robustness_traces` and verifying against `confusion_matrix` yields:
- `pub_05_splunk_schtasks`: `FP = 2`, `TN = 2` (per config)
- `syn_01_certutil_decode`: `FP = 1`, `TN = 3` (per config)
- **Aggregate per config (`D-A`, `D-G`):** `FP = 3`, `TN = 5`, `FPR = 37.5%`
- **Combined (`D-A` + `D-G`):** `FP = 6`, `TN = 10`, `FPR = 37.5%`

## 3. Section 7 — Freeze & Input Integrity Verification
Verified with **zero mismatches** (`all_integrity_checks_passed = true` in `TASK04B_CORRECTED_METRICS.json`):
- `TASK04A_REVIEW_PACKAGE.zip` (`testzip() == None`): `32` frozen `.json` decisions and `24` compiled `.yml` files.
- All `32` decision hashes, `24` YAML hashes, and `9` source hashes match `TASK04A_EXECUTION_MANIFEST.json`.
- `SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json`, `task03_benign_robustness_events.jsonl`, and all `16` `evaluation_events.jsonl` files match `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`.
- Rebuilt `M2_A` (`D-A`) and `M3` (`D-G`) cells match `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` on all `canonical_registry_sha256`, `alias_map_sha256`, `requirement_bundle_sha256`, and `request_payload_sha256` hashes (`0` mismatches).
