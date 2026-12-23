# Bounded Experiment & Acceptance Plan (Post-Thesis / Optional Refinement Gate)

- **Status:** Pre-registered experimental design (`0` LLM inference executed; do **not** execute without explicit researcher authorization).
- **Baselines Preserved:** Frozen `E2` (`D-A`, `D-G`, `M2_A`, `M3`, `M2_B`) and `BP-EGDG v1.2` (`D-A_BP`, `D-G_BP`).

---

## 1. Paired Intervention Matrix & Estimated Computational Cost

Based on observed E2 `gpt-oss:20b` telemetry ([FINAL01_COMPUTATIONAL_COST.json](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_COMPUTATIONAL_COST.json): mean `275.69 s` / call, mean `6,105` total tokens / call):

| Arm | Intervention | Cells | Est. Unique LLM Calls | Est. Inference Time (`gpt-oss:20b`) |
|---|---|---:|---:|---:|
| **Arm A (Det. Additive)** | Additive `E2 + TypedClaimBundle` (`0` LLM) | `32` (`D-A+`, `D-G+`) | `0` | `< 30 s` (CPU) |
| **Arm B (LLM Single-Stage)** | `M3+` over `TypedClaimBundle` (`13` live + `1` reused) | `16` | `13` | `~60 min` (`~3,580 s`) |
| **Arm C (LLM Two-Stage)** | LLM Behavioral Analysis + LLM Selection | `16` | `26` | `~120 min` (`~7,160 s`) |
| **Arm D (Held-Out)** | Unseen non-dev-exposed CTI tickets (new dataset) | `>= 20` | `>= 20` | `>= 92 min` |

---

## 2. Pre-Registered Acceptance & Non-Regression Criteria
Any proposed refinement **must** satisfy **all** of the following before replacing `E2 M3`:
1. **Non-Regression on E2 Coverage:** Positive generation coverage `>= 13/15` (`86.67%`) with `0` `C0` regressions and `VALID_ABSTENTION` on `syn_08`, `pub_04`, `syn_06` (unless multi-event/additional telemetry is explicitly supplied).
2. **Semantic Fidelity Improvement:** Provisional core behavioral alignment `> 6/15` and provisional full semantic completeness `> 3/15` under `TASK03H` / `FINAL-02` rubric.
3. **Detection Effectiveness:** End-to-end attack recall `>= 11/17` (`64.71%`), Conditional F1 `>= 0.846` (matching `D-A`/`D-G`), and Benign Robustness FPR `< 0.375` (`< 3/8`).
4. **KG Attribution:** Preserve `M2_A`/`M3`/`M2_B` and `D-A`/`D-G` paired controls; measure KG contribution via corroboration + contract stability without forcing `GRAPH_ONLY` predicates.
5. **Generalization Gate:** Development-exposed `16`-ticket results must be reported separately from any independent held-out evaluation (`Arm D`).
