# FINAL06B Supplementary & Robustness Reconciliation

## 1. Separate E2 Benign Robustness (`FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv`)

Evaluated on a separate `8`-event benign robustness fixture (`SEPARATE_E2_BENIGN_ROBUSTNESS_POPULATION`), strictly separated from SIED Conditional FPR:

- `D-A`: `8` evaluated, `3 FP`, `5 TN`, `37.5% FPR`
- `D-G`: `8` evaluated, `3 FP`, `5 TN`, `37.5% FPR`
- `M2_A`: `8` evaluated, `3 FP`, `5 TN`, `37.5% FPR`
- `M2_B`: `4` evaluated, `2 FP`, `2 TN`, `50.0% FPR`
- `M3`: `8` evaluated, `3 FP`, `5 TN`, `37.5% FPR`

## 2. Supplementary BP-EGDG v1.2 (`TASK05B_COMPARATIVE_METRICS.json`, `TASK05B_32_CELL_RESULTS.csv`, `TASK05B_REJECTION_ROOT_CAUSE.csv`)

- Scope: `SUPPLEMENTARY_EXPERIMENT_ONLY` (`TASK05B_MIXED_RESULTS`), isolated from primary E2 metrics.
- Generation outcomes (`D-A_BP` and `D-G_BP` identical): `8/15` positive cases compiled, `5 C0_V41_REJECTED`, `2 BEHAVIORAL_VERIFICATION_REJECTED`, `1` negative control abstention.
- SIED Conditional (`22` determinate events): `TP=9`, `FP=0`, `TN=11`, `FN=2`, `Precision=100.0%`, `Recall=81.82%`, `F1=90.0%`, `FPR=0.0%`.
- End-to-End Attack Recall: `9/17` (`52.94%`), now rendered in its own `E2E Attack Recall` column rather than under `Cond. FPR`.
- Separate Benign Robustness (`10` events): `3 FP`, `7 TN`, `30.0% FPR`.
