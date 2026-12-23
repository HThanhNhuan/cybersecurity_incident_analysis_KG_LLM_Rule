# SIGMAGEN — TASK 03C FULL SIED V1 BENCHMARK REPORT

## 1. Executive Summary

- **Scope:** 16 SIED V1 cases (15 positive + `syn_08_insufficient_evidence_ctrl` control) × 3 configurations (`M2_A`, `M3`, `M2_B`) = **48 cells** (**broader benchmark evaluation**, not independent held-out).
- **Model:** `gpt-oss:20b` (digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `temperature=0.0`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`).

## 2. Aggregate Comparison (`M2_A` vs `M3` vs `M2_B`)

| Config | Pos Compiled | Pos Coverage | >= 80% (12/15) | SYN08 Control | Cond TP/FP/TN/FN | Cond P / R / F1 | E2E Pos Recall | New Live Reqs | New Inf (s) |
| :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | ---: | ---: |
| `M2_A` | 3/15 | 20.0% | `False` | `ABSTAINED` | 6/0/6/0 | 1.0 / 1.0 / 1.0 | 0.3529 (6/17) | 13 | 1941.454 |
| `M3` | 3/15 | 20.0% | `False` | `ABSTAINED` | 6/0/6/0 | 1.0 / 1.0 / 1.0 | 0.3529 (6/17) | 10 | 2168.28 |
| `M2_B` | 2/15 | 13.33% | `False` | `ABSTAINED` | 4/0/4/0 | 1.0 / 1.0 / 1.0 | 0.2353 (4/17) | 10 | 1586.139 |

## 3. Artifacts

- `TASK03C_CASE_LEVEL_RESULTS.csv`, `TASK03C_AGGREGATE_METRICS.csv`, `TASK03C_KG_CONTRIBUTION_MATRIX.csv`, `TASK03C_FAILURE_ANALYSIS.csv`, `TASK03C_BENIGN_ROBUSTNESS_RESULTS.csv`, `TASK03C_EVENT_LEVEL_REPLAY.json`, `TASK03C_LIVE_RESULTS.json`.

**Status:** `TASK03C_FULL_BENCHMARK_RESULTS_READY`
