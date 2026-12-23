# SIGMAGEN — TASK 03H-D BEHAVIORAL EFFECTIVENESS & KG RECONCILIATION REPORT

## 1. Feasibility vs. Behavioral Effectiveness ([TASK03H_D_COMPLETE_EVENT_ACCOUNTING.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_d_scientific_review/TASK03H_D_COMPLETE_EVENT_ACCOUNTING.csv))

| Metric (15 Positive Cases, 17 GT `ATTACK`, 23 GT `BENIGN`, 15 GT `UNKNOWN`) | `M2_A` | `M3` | `M2_B` |
| :--- | :---: | :---: | :---: |
| **Structural / Grounding / C0 Feasible Cases** | 13 / 13 / 13 | 13 / 13 / 13 | 13 / 13 / 13 |
| **Compiled & Valid Cases** | 12/15 (80.00%) | 12/15 (80.00%) | 12/15 (80.00%) |
| **Conditional TP / FP / TN / FN** | 9 / 1 / 17 / 6 | 10 / 2 / 17 / 3 | 9 / 1 / 18 / 4 |
| **Conditional Precision / Recall / F1** | 0.9000 / 0.6000 / 0.7200 | 0.8333 / 0.7692 / 0.8000 | 0.9000 / 0.6923 / 0.7826 |
| **End-to-End Positive Recall (`TP / 17`)** | 9/17 (52.94%) | 10/17 (58.82%) | 9/17 (52.94%) |
| **Conditional `UNKNOWN` / `SKIPPED` / `INDETERMINATE` / `ERROR`** | 12 / 9 / 1 / 0 | 11 / 8 / 1 / 0 | 11 / 8 / 1 / 0 |

## 2. Why Task 03H-C Live Revisions Did Not Increase `TP`

- **`pub_06_otrf_registry_run_key__M2_B` (`SUCCEEDED`):** Replay returned `TP=0, FP=0, TN=2, FN=0` because `pub_06` has `0` determinate `ATTACK` events in `BAL_GT_PATH` (`NOT_EVALUATED` for attack detection).
- **`syn_07_startup_folder_drop__M2_A` (`SUCCEEDED`):** Compiled `Image endswith \powershell.exe and TargetFilename contains \Start Menu\Programs\Startup\`, but replay returned `TP=0, FP=0, TN=2, FN=2` because the held-out `ATTACK` events (`SYN07_EVAL_01`, `SYN07_EVAL_02`) use `wscript.exe` (`updater.vbs`) and `cmd.exe` (`helper.lnk`), not `powershell.exe`.
- By contrast, `M3`'s P11 offline recovery of `syn_05_wmic_shadowcopy_delete__M3` added `+2 TP`, raising `M3` end-to-end recall from `47.06%` to `58.82%`.

## 3. KG Attribution & Historical Comparison

- **KG Attribution ([TASK03H_D_KG_ATTRIBUTION_RECONCILIATION.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_d_scientific_review/TASK03H_D_KG_ATTRIBUTION_RECONCILIATION.csv)):** `M3` had `14` KG-available canonical predicates, but **0** graph-supported predicates were selected or compiled (`graph_exclusive_causal_contribution = 0`). `M3`'s higher conditional F1 (`0.8000` vs `0.7200` / `0.7826`) cannot be claimed as KG-exclusive causal superiority.
- **Historical Progression:** Reconciled across `Task 03C`, `Task 03G`, `Task 03H-A`, and `Task 03H-C` in [TASK03H_D_HISTORICAL_COMPARISON.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_d_scientific_review/TASK03H_D_HISTORICAL_COMPARISON.csv).
