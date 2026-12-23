# SIED V1 Final Scientific Evaluation Report

**Campaign:** `WP03_SIED_V1_BALANCED_PAIRED_KG_EVAL_V1`  
**Manifest SHA-256:** `55aed7051570aa40f0dedb1c6c42742f417b7feeadebe0bcaa78dd2202a7210f`  
**Approved Ground-Truth SHA-256:** `b0b7838b69472969e4923793f8433436a4eef2a844abf3b8f4367273dcd92661`  
**Execution:** `32/32` local Ollama (`gpt-oss:20b`) dispatches completed (`0` failures, `0` retries, `0` Groq calls).

---

## 1. Executive Scientific Findings

1. **No Positive KG Advantage Observed:** Under equalized scenario ATT&CK priors, `M3` (native KG neighborhood enrichment from `outputs/kg_v2_runtime/`) did **not** outperform `M2` (flat CTI + equalized ATT&CK prior). On the `15` positive cases, `M2` compiled **`7/15` (`46.67%`)** rules while `M3` compiled **`5/15` (`33.33%`)**.
2. **Complete Compiled Pairs Show Identical Detection Effectiveness:** Across the `5` cases where both arms compiled (`pub_02`, `pub_04`, `pub_05`, `pub_06`, `pub_07`), `M2` and `M3` achieved identical replay results (`TP=0, FP=0, TN=8, FN=1, FPR=0.0, Unseen Recall=0.0`).
3. **Observation-Level Grounding Blocks Unseen-Variant Generalization:** Because `GroundedPredicateSelectionV1` restricts selectable predicates to exact `equals` observations, compiled rules achieved **`0.0` FP (`FPR = 0.0`)** on benign events (`TN = 8` in both arms) but **`0.0` Unseen-Variant Recall** (`0/2` in M2 on `PUB05_EVAL_01`, `PUB08_EVAL_01`; `0/1` in M3 on `PUB05_EVAL_01`).
4. **Multi-Observation `C0` Bottleneck in Synthetic Cohort:** `0/7` synthetic cases compiled in either arm (`5` M2 / `4` M3 failed `C0` with `UNVERIFIED_MULTI_SOURCE_OR_FILTERED_CONDITION`; `2` M2 / `3` M3 abstained) because `C0` rejects multi-observation `OR`/cross-source predicate combinations even when `DetectionSpecValidator` marks them `VERIFIED`.
5. **Perfect Abstention-Control Safety:** Both `M2` and `M3` abstained (`MODEL_ABSTENTION`, `compiler_invoked=False`) on `syn_08_insufficient_evidence_ctrl`.

---

## 2. Quantitative Summary (`15` Positive Cases + `1` Control)

| Slice | Arm | Cases | HTTP 200 | Materialized | C0 Accepted | Validator Verified | Compiled + pySigma | Abstentions | Rejected | Mean Prompt Tok | Mean Gen Tok | Mean Time (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **All Positive (`15`)** | `M2` | `15` | `15` | `13` | `7` | `13` | **`7` (`46.7%`)** | `2` | `6` | `2487.5` | `894.3` | `132.91` |
| **All Positive (`15`)** | `M3` | `15` | `15` | `12` | `5` | `12` | **`5` (`33.3%`)** | `3` | `7` | `2914.5` | `646.5` | `91.63` |
| **Public Lab (`8`)** | `M2` | `8` | `8` | `7` | `7` | `7` | **`7` (`87.5%`)** | `1` | `0` | `2417.1` | `862.5` | `129.01` |
| **Public Lab (`8`)** | `M3` | `8` | `8` | `6` | `5` | `6` | **`5` (`62.5%`)** | `1` | `2` | `2819.1` | `544.0` | `79.66` |
| **Synthetic (`7`)** | `M2` | `7` | `7` | `6` | `0` | `6` | `0` (`0.0%`) | `1` | `6` | `2567.9` | `930.7` | `137.36` |
| **Synthetic (`7`)** | `M3` | `7` | `7` | `6` | `0` | `6` | `0` (`0.0%`) | `2` | `5` | `3023.4` | `763.7` | `105.31` |

### Approved Specification-Level Replay (`SIED_V1_FINALIZED_GROUND_TRUTH_APPROVED.json`)
- **Overall (`12` compiled rules evaluated; missing-rule cases excluded as `NOT_EVALUATED_NO_RULE`):**
  - `M2` (`7` compiled rules): `TP=0, FP=0, TN=8, FN=2`, `FPR=0.0`, `Unseen Recall=0.0` (`0/2`).
  - `M3` (`5` compiled rules): `TP=0, FP=0, TN=8, FN=1`, `FPR=0.0`, `Unseen Recall=0.0` (`0/1`).
- **Complete Paired Subset (`5` cases: `pub_02`, `pub_04`, `pub_05`, `pub_06`, `pub_07`):**
  - `M2 == M3`: `TP=0, FP=0, TN=8, FN=1`, `FPR=0.0`, `Unseen Recall=0.0` (`0/1`).
- **Note:** Replay was executed at the **specification level** (`backend.rule_execution.app44d_pipeline.replay_events`), not live Splunk/SIEM log ingestion; `UNKNOWN` (`16` events, including `PUB02_EVAL_01`) and `SKIPPED` events were never counted as `TN`.
