# SIGMAGEN — TASK 03G GATE 2 POST-RUN RECONCILIATION REPORT

## 1. Root Cause & Zero-Inference Recovery

After the researcher-executed live benchmark completed all 48 cells in `docs/research_refinement/task03g_runs/50acdc2519d2/`, the original finalizer in `scripts/run_task03g_improved_benchmark.py` crashed with `ValueError: invalid literal for int() with base 10: 'N'` because `"N/A"` contains `"/"` and triggered `if "/" in val: h_str, t_str = val.split("/", 1); int(h_str)`.

Recovery was performed with **zero additional LLM inference** via the isolated standalone post-run finalizer [finalize_task03g_live_results.py](file:///c:/CT502H/thesis-cti/scripts/finalize_task03g_live_results.py), leaving all raw responses, cell checkpoints, the frozen execution manifest, and the original runner bit-for-bit untouched.

- **Original Manifest SHA-256 (Preserved):** `50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50`
- **Original Runner SHA-256 (Preserved):** `c1f7196229c5bcb8d9db77168695421943af8d2a3228987f90b6deedd86f5897`
- **Validated Checkpoints:** `48/48` (`0` foreign/corrupt)
- **Validated Unique Responses:** `38/38` (`transport_status == "OK": 38`, `transport_error: 0`, `0` foreign/corrupt)
- **Additional LLM Inference Executed:** `0`
- **Regression Suite:** `13 passed in 5.49s` ([raw_pytest_output.txt](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/raw_pytest_output.txt))

---

## 2. Reconciled Aggregate Results (15 Positive Cases + 1 Control Case per Configuration)

| Metric | `M2_A` | `M3` | `M2_B` |
| :--- | :---: | :---: | :---: |
| **Positive Cases Compiled & Valid** | **10/15 (66.67%)** | **11/15 (73.33%)** | **10/15 (66.67%)** |
| **`SYN08` Control Abstained** | 1/1 (`DETERMINISTIC_PREFLIGHT_ABSTENTION`) | 1/1 (`DETERMINISTIC_PREFLIGHT_ABSTENTION`) | 1/1 (`DETERMINISTIC_PREFLIGHT_ABSTENTION`) |
| **Unique Executed Live Requests** | 14 | 12 | 12 |
| **Reused Identical-Batch Responses** | 0 | 2 | 2 |
| **Deterministic Preflight Abstentions** | 2 | 2 | 2 |
| **LLM Abstentions** | 1 | 0 | 0 |
| **Conditional TP / FP / TN / FN** | 9 / 1 / 15 / 4 | 8 / 2 / 15 / 3 | 9 / 1 / 15 / 4 |
| **Conditional Precision / Recall / F1** | 0.9000 / 0.6923 / 0.7826 | 0.8000 / 0.7273 / 0.7619 | 0.9000 / 0.6923 / 0.7826 |
| **Conditional FPR** | 0.0625 | 0.1176 | 0.0625 |
| **End-to-End Positive Recall (`TP / 17`)** | 9/17 (0.5294) | 8/17 (0.4706) | 9/17 (0.5294) |
| **Exact-Repeat Recall (Cond / E2E)** | 5/5 (1.0000) / 5/7 (0.7143) | 4/4 (1.0000) / 4/7 (0.5714) | 4/5 (0.8000) / 4/7 (0.5714) |
| **Unseen-Variant Recall (Cond / E2E)** | 4/8 (0.5000) / 4/10 (0.4000) | 4/7 (0.5714) / 4/10 (0.4000) | 5/8 (0.6250) / 5/10 (0.5000) |
| **Benign Robustness FPR (`FP / 8`)** | 1/8 (0.1250) | 3/8 (0.3750) | 3/8 (0.3750) |
| **UNKNOWN / INDETERMINATE / ERROR / SKIPPED (Cond)** | 9 / 1 / 0 / 6 | 10 / 0 / 0 / 8 | 9 / 1 / 0 / 7 |
| **KG Available / Selected / Compiled** | 0 / 0 / 0 | 14 / 0 / 0 | 0 / 0 / 0 |
| **Unique Inference Latency (s)** | 2871.61 | 2449.155 | 1978.872 |
| **Unique Prompt / Eval Tokens** | 37,212 / 21,289 | 36,371 / 19,703 | 35,017 / 16,119 |

---

## 3. Exported Artifacts

- [TASK03G_AGGREGATE_METRICS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_AGGREGATE_METRICS.csv)
- [TASK03G_CASE_LEVEL_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_CASE_LEVEL_RESULTS.csv)
- [TASK03G_EVENT_LEVEL_RESULTS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_EVENT_LEVEL_RESULTS.csv)
- [TASK03G_GENERALIZATION_METRICS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_GENERALIZATION_METRICS.csv)
- [TASK03G_BENIGN_ROBUSTNESS.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_BENIGN_ROBUSTNESS.csv)
- [TASK03G_FINALIZED_SUMMARY.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_FINALIZED_SUMMARY.json)
- [TASK03G_POSTRUN_INTEGRITY_REPORT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03g_gate2_postrun_finalization/TASK03G_POSTRUN_INTEGRITY_REPORT.json)

**Status:** `TASK03G_GATE2_POSTRUN_FINALIZATION_RESULTS_READY`
