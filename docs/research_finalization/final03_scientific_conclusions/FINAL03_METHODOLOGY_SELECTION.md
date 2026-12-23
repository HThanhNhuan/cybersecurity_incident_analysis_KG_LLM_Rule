# FINAL-03: Methodology Selection & Trade-Off Analysis

- **Recommended Working Selection (Subject to Researcher Approval):**
  1. **Retain `E2 M3` (`task03j_e2_brgdg_v1`)** as the primary LLM + Knowledge Graph research configuration.
  2. **Retain `D-A` and `D-G`** as deterministic comparative baselines (and `M2_A` / `M2_B` as LLM flat / matched-reference controls).
  3. **Present `BP-EGDG` (`task05_behavior_preserving_v1_2`)** as a **supplementary exploratory experiment**, not as the replacement primary methodology.

---

## 1. Comparative Trade-Offs Across Methodologies

| Dimension | `E2 M3` (LLM + KG) | `D-A` / `D-G` (Det. Baselines) | `BP-EGDG v1.2` (`D-A_BP` / `D-G_BP`) |
|---|---|---|---|
| Positive Generation Coverage | **Highest (`13/15`, 86.7%)** | `12/15` (80.0%) | Lowest (`8/15`, 53.3%) |
| End-to-End Attack Recall (`17` events) | **`11/17` (64.71%)** | **`11/17` (64.71%)** | `9/17` (52.94%) |
| Conditional Precision / FPR | `84.62%` / `9.52%` (`2` FP) | `84.62%` / `10.53%` (`2` FP) | **`100.00%` / `0.00%` (`0` FP)** |
| Conditional F1 | `78.57%` (`36` eval) | `84.62%` (`32` eval) | **`90.00%` (`22` eval)** |
| Provisional Core Alignment / Full Completeness | `6/15` / `3/15` | `6/15` / `3/15` | `6/15` / `1/15` |
| Negative Control (`syn_08`) | `VALID_ABSTENTION` | `VALID_ABSTENTION` | `VALID_ABSTENTION` |
| Runtime / Cost | `3580.45 s` LLM (`81,183` tok) | `0` LLM calls (deterministic) | `0` LLM calls (deterministic) |

**Why `M3` is NOT claimed superior across all criteria:**
- `M3` achieved higher positive compilation coverage (`13/15` vs `12/15`) and ties `D-A`/`D-G` on end-to-end attack recall (`11/17`), **but** `D-A`/`D-G` achieved higher Conditional F1 (`84.62%` vs `78.57%`) and Conditional Recall (`84.62%` vs `73.33%`) at zero LLM inference cost, and `BP-EGDG` achieved higher Conditional Precision (`100.00%` vs `84.62%`) on its `8` compiled rules.

---

## 2. Evidence-Supported Reasons for Not Adopting `BP-EGDG v1.2` as Replacement

1. **Severe Coverage & End-to-End Recall Regression:** Positive generation coverage fell from `12/15` (`D-A`/`D-G`) and `13/15` (`M3`) to **`8/15` (`53.3%`)**, reducing end-to-end attack recall from `11/17` (`64.71%`) to **`9/17` (`52.94%`)** and provisional full semantic completeness from `3/15` to **`1/15`**.
2. **Isolated Implementation Defects in v1.2:** All `14` rejected cells (`7` tickets × `2` configs) stemmed from v1.2 prototype defects—specifically non-Image claim omissions in `extract_typed_behavioral_claims_v31` (`PUB02`, `PUB03`, `SYN02`, `SYN05`, `SYN07`, `PUB07`) and naive substring matching in `verify_task05_final_behavioral_v32` (`PUB06`).
3. **Permissive `dns_query` Actor-Only Compilation (`PUB04`, `SYN06`):** `C0-V4.1` only prohibits `IMAGE_ONLY_BRANCH` on `process_creation`, allowing `PUB04` (`\powershell.exe`) and `SYN06` (`\cmd.exe or \powershell.exe`) to compile under `dns_query` without any domain/C2/listener predicates—false recovery rather than faithful behavioral preservation.
4. **Zero KG Differential (`D-G_BP` vs `D-A_BP`):** Both BP configurations produced 100% identical normalized DNF across all `8` compiled tickets, providing no evidence of KG-driven improvement under BP-EGDG v1.2.
5. **No Retrospective Cherry-Picking:** Per scientific governance, case-specific wins from BP-EGDG (`syn_03` `scrobj.dll`, `syn_04` `procdump.exe OR procdump64.exe`) are **not** combined with `E2 M3` into an untested hybrid methodology.
