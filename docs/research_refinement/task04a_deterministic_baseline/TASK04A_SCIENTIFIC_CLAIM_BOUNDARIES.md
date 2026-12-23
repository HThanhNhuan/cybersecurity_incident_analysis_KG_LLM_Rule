# Task 04A Scientific Claim Boundaries & Controlled Baseline Interpretation

## 1. Study Design & Scope
- **Nature of Evaluation:** Exploratory post-hoc controlled deterministic no-LLM baseline (`D-A` using frozen `M2_A` inputs; `D-G` using frozen `M3` inputs) across 32 cells (`16` tickets × `2` configurations; `15` positive tickets + `1` negative control `syn_08_insufficient_evidence_ctrl`) and `114` SIED V1 event-ledger rows (`57 × 2`).
- **Not a Held-Out Test:** All 16 tickets come from the frozen development benchmark; Task 04A measures deterministic selection capability vs. the frozen E2 LLM pipeline under identical grounding, C0, behavioral verification, and replay rules.
- **Zero Inference Guarantee:** `Additional LLM inference executed = 0`. Remaining E2 live inference budget (`17`) and frozen E2 closure manifest (`e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127`) are completely untouched.

## 2. Empirical Results (`D-A` vs `D-G`)
| Metric | `D-A` (Flat `M2_A` inputs) | `D-G` (Graph `M3` inputs) | Overall (32 cells) | Positive Only (30 cells) |
| --- | ---: | ---: | ---: | ---: |
| Compiled & pySigma-valid | 12 / 16 | 12 / 16 | 24 / 32 | 24 / 30 |
| Abstained | 3 / 16 | 3 / 16 | 6 / 32 | 4 / 30 |
| Behavioral Rejected | 1 / 16 (`syn_07`) | 1 / 16 (`syn_07`) | 2 / 32 | 2 / 30 |
| SIED V1 TP / FP / TN / FN | 11 / 3 / 37 / 6 | 11 / 3 / 37 / 6 | 22 / 6 / 74 / 12 | 22 / 6 / 70 / 12 |
| Recall / Precision / F1 | 0.6471 / 0.7857 / 0.7097 | 0.6471 / 0.7857 / 0.7097 | 0.6471 / 0.7857 / 0.7097 | 0.6471 / 0.7857 / 0.7097 |
| FPR (SIED V1) | 0.0750 | 0.0750 | 0.0750 | 0.0789 |
| Benign Robustness FP | 0 / 8 | 0 / 8 | 0 / 16 | 0 / 16 |
| Mean Selection Latency (s) | 0.000937 | 0.000000 | 0.000469 | 0.000500 |
| Mean End-to-End Latency (s) | 0.016965 | 0.015623 | 0.016294 | 0.017368 |

- **Negative Control (`syn_08_insufficient_evidence_ctrl`):** Abstained cleanly in both `D-A` and `D-G` (`FP = 0`).

## 3. Section 14 Reporting Corrections (E2 Reference Baseline)
1. **Model Identity:** The frozen E2 closure manifest (`TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`) runs **`gpt-oss:20b`** (`digest: f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `MXFP4`, `temperature=0.0`) via local Ollama — **not** `qwen3`.
2. **Knowledge Graph Provenance Attribution (`BOTH` vs `GRAPH_ONLY`):**
   - Joint flat+graph support (`BOTH`) is legitimate Knowledge Graph provenance, not zero provenance.
   - In E2 `M3` (`gpt-oss:20b`), `8` selected / `8` verified predicates carried `BOTH` support (`0` `GRAPH_ONLY`).
   - In Task 04A `D-G`, **`11` / `36` selected predicates carried `BOTH` support** (`25` `FLAT_ONLY`, `0` `GRAPH_ONLY`), whereas `D-A` had `36` `FLAT_ONLY` (`0` `BOTH`, `0` `GRAPH_ONLY`).

## 4. What Task 04A Establishes (and Does Not Establish)
- **What deterministic selection already achieves:** Without any LLM call (`< 20 ms` end-to-end), deterministic feasibility/closure selection compiles `12 / 16` rules per configuration with `0` benign FPs, `Recall = 0.6471`, `Precision = 0.7857`, and `100%` abstention on `syn_08`.
- **Where deterministic selection falls short (potential LLM value):** When multiple `LITERAL_REFERENCE_SUPPORT` candidates exist within an observation, rank-order deterministic selection picked generic substrings (e.g., `.hta` in `syn_02` causing `FP=1, FN=1`; `.dll` in `syn_03` causing `FP=1`) rather than semantically diagnostic indicators (`http://` or `scrobj.dll`), and produced a backslash-containing objective string rejected by the E2 behavioral verifier in `syn_07`.
- **Why `D-A` and `D-G` tied on detection metrics:** Because `D-G` introduced `11` `BOTH`-provenance predicates but `0` `GRAPH_ONLY` predicates, the KG did not supply unique missing predicates beyond flat retrieval in these 16 tickets.
- **Boundary on `E2` Batch 03/04:** This offline baseline does **not** authorize Batch 03 or Batch 04 live inference; `TASK04A_SEMANTIC_ALIGNMENT_AUDIT.csv` retains `PENDING_RESEARCHER_REVIEW` for human inspection.
