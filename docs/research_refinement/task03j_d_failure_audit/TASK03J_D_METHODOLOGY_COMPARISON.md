# TASK 03J-D — Cross-Milestone Methodology Comparison

**Additional LLM Inference Executed**: `0`

| Dimension | Task 03H-C (Bounded Revision) | Task 03I (First-Pass Paired) | Task 03I-D (Offline Reconciliation) | Task 03J-C (BRG-DG First-Pass) | Task 03J-D (Offline Diagnostic) |
|---|---|---|---|---|---|
| **Experiment Type** | Bounded 5-req revision on 03G | Clean first-pass 48-cell | Separate offline claim-scope reconciliation | Clean first-pass 48-cell (BRG-DG) | Separate offline verifier-defect diagnostic |
| **Coverage (M2_A / M3 / M2_B)** | `12/15` / `12/15` / `12/15` | `12/15` / `11/15` / `10/15` | `12/15` / `12/15` / `11/15` | `5/15` / `6/15` / `8/15` | `9/15` / `8/15` / `11/15` |
| **M3 Cond. Precision / Recall / F1** | `83.33%` / `76.92%` / `80.00%` | `91.67%` / `73.33%` / `81.48%` | `91.67%` / `73.33%` / `81.48%` | `100.0%` / `100.0%` / `100.0%` (`TP=2,FN=0` on 6 rules) | Diagnostic only (`+2` M3 cells) |
| **M3 End-to-End Attack Recall** | `58.82%` (`10/17`) | **`64.71%`** (`11/17`) | **`64.71%`** (`11/17`) | `11.76%` (`2/17`) | Diagnostic only |
| **M2_B End-to-End Attack Recall** | `52.94%` (`9/17`) | `47.06%` (`8/17`) | `47.06%` (`8/17`) | `47.06%` (`8/17`) | Diagnostic only |
| **M3 Benign Robustness FPR** | `2/8` (`25%`) / see 03H-C | `3/8` (`37.5%`) | `3/8` (`37.5%`) | `2/4` (`50.0%`) | N/A |
| **Evidence Traceability** | Candidate + C0 + flat claim check | Candidate + C0 + compatibility view | Added claim-scope reconciliation | Full typed reqs + mapping + P28 verifier (over-rejected by 3 bugs) | Separates verifier bugs from real gaps |
| **KG Contribution (M3)** | `NOT_ESTABLISHED` | `11` raw graph citations, `11` compiled `BOTH`, `0` `GRAPH_ONLY` | Reconciled `11` raw citations, `NOT_ESTABLISHED` | `4` raw graph citations, `0` `GRAPH_ONLY`, `NOT_ESTABLISHED` | `NOT_ESTABLISHED` |
| **Unique Live Inference Cost** | `38` (03G) + `5` (03H-C) | `38` unique (`6,767.579s`, `123,623` prompt / `46,741` eval tokens) | `0` additional | `37` unique (`9,064.265s`, `138,410` prompt / `59,925` eval tokens) | `0` additional |
| **Key Limitations** | Mixes first-pass + revision | `pub_01` pending claim-scope; `pub_07` `-Exec` omission | `M3` still `12/15`, pending researcher review | Hard-blocked by 3 verifier/rank bugs + rigid role mapping | Even fixed, `8/15`–`11/15` (still below 03I) |
