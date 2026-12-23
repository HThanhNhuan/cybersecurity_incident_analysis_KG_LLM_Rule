# FINAL-01 Controlled Five-Configuration Comparative Results

## 1. Five-Configuration Quantitative Summary (80 Cells, 285 SIED Rows)
From [FINAL01_FIVE_CONFIGURATION_METRICS.json](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_FIVE_CONFIGURATION_METRICS.json):

| Metric | `D-A` (Det Flat) | `D-G` (Det Graph) | `M2_A` (LLM Flat) | `M3` (LLM + KG) | `M2_B` (LLM Matched) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Positive Coverage (`/15`) | 12 / 15 | 12 / 15 | 10 / 15 | **13 / 15** | 10 / 15 |
| Structural / Partial Scope | 11 / 1 | 11 / 1 | 7 / 3 | 10 / 3 | 9 / 1 |
| C0 / Behavioral Rejections | 0 / 1 | 0 / 1 | 1 / 2 | **0 / 0** | 0 / 3 |
| Pos Abstentions / Neg Ctrl | 2 / `VALID_ABSTENTION` | 2 / `VALID_ABSTENTION` | 2 / `VALID_ABSTENTION` | 2 / `VALID_ABSTENTION` | 2 / `VALID_ABSTENTION` |
| SIED Conditional (Eval / TP / FP / TN / FN) | 32 / 11 / 2 / 17 / 2 | 32 / 11 / 2 / 17 / 2 | 31 / 9 / 1 / 18 / 3 | 36 / 11 / 2 / 19 / 4 | 27 / 7 / 2 / 15 / 3 |
| Conditional Precision / Recall / F1 | 84.62% / **84.62%** / **84.62%** | 84.62% / **84.62%** / **84.62%** | **90.00%** / 75.00% / 81.82% | 84.62% / 73.33% / 78.57% | 77.78% / 70.00% / 73.68% |
| Conditional FPR | 10.53% | 10.53% | **5.26%** | 9.52% | 11.76% |
| E2E Attack Recall (`TP / 17`) | **64.71%** (`11/17`) | **64.71%** (`11/17`) | 52.94% (`9/17`) | **64.71%** (`11/17`) | 41.18% (`7/17`) |
| Exact-Repeat E2E (`7`) / Cond | 71.43% (`5/7`) / 100.0% | 71.43% (`5/7`) / 100.0% | 57.14% (`4/7`) / 80.0% | 71.43% (`5/7`) / 83.33% | 42.86% (`3/7`) / 75.0% |
| Unseen-Variant E2E (`10`) / Cond | 60.00% (`6/10`) / 75.0% | 60.00% (`6/10`) / 75.0% | 50.00% (`5/10`) / 71.43% | 60.00% (`6/10`) / 66.67% | 40.00% (`4/10`) / 66.67% |
| Benign Robustness (FP / TN / FPR) | 3 / 5 / 37.50% | 3 / 5 / 37.50% | 3 / 5 / 37.50% | 3 / 5 / 37.50% | 2 / 2 / 50.00% |

## 2. Controlled LLM Contribution (`D-A vs M2_A` & `D-G vs M3`)
From [FINAL01_LLM_CONTRIBUTION_PAIRED_ANALYSIS.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_LLM_CONTRIBUTION_PAIRED_ANALYSIS.csv):
- **`D-G vs M3`:** `12` both-compiled (`10` `IDENTICAL_DETECTION_LOGIC`, `2` `ADDITIONAL_SUPPORTED_COVERAGE` on `pub_02` and `pub_03`), `1` `LLM_ONLY` (`syn_07`, where `M3` avoided P54's lexical bug but scored `TP=0, FN=2` on SIED), `3` neither-compiled (`pub_04`, `syn_06`, `syn_08`). `M3` tied `D-G` on E2E attack recall (`11/17`), FP (`2`), and benign FP (`3/8`), with lower conditional F1 (`78.57%` vs `84.62%`) due to `syn_07`'s `2` FNs.
- **`D-A vs M2_A`:** `9` both-compiled (`8` `IDENTICAL_DETECTION_LOGIC`, `1` `ADDITIONAL_SUPPORTED_COVERAGE` on `pub_02`), `3` `DET_ONLY` (`pub_03`, `pub_08`, `syn_02` failed C0/behavioral verification under `M2_A`), `1` `LLM_ONLY` (`syn_07`), `3` neither. `M2_A` achieved `TP=9` (`52.94%` E2E) vs `D-A`'s `TP=11` (`64.71%`).
- **Conclusion:** On this development-exposed 16-ticket benchmark under strict C0/E2 grounding, LLM selection did **not** improve SIED detection recall or precision over the deterministic baseline; where both compiled, `18 / 21` pairs produced identical normalized DNF logic.

## 3. Controlled KG Contribution (`M3 vs M2_A`, `M3 vs M2_B`, `D-G vs D-A`)
From [FINAL01_KG_CONTRIBUTION_PAIRED_ANALYSIS.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_KG_CONTRIBUTION_PAIRED_ANALYSIS.csv) and [FINAL01_PREDICATE_LINEAGE_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_PREDICATE_LINEAGE_AUDIT.csv):
- **10-Stage Predicate Lineage (`M3`):** `36` retrieved graph refs -> `11` `BOTH` + `3` `GRAPH_ONLY` candidates -> `12` `BOTH` + `0` `GRAPH_ONLY` selected -> `12` `BOTH` + `0` `GRAPH_ONLY` verified -> `12` `BOTH` + `0` `GRAPH_ONLY` compiled (`23` `FLAT_ONLY`). All `3` `GRAPH_ONLY` candidates (`pub_05`, `pub_07`, `syn_01`) were omitted because flat/joint candidates already satisfied all mandatory behavioral requirements with higher rank/specificity.
- **Detection Benefit:** `M3` compiled `13/15` vs `M2_A`/`M2_B`'s `10/15` (avoiding `M2_A`'s `C0` and contract-formatting rejections on `pub_03`, `pub_08`, `syn_02`), while `D-G` vs `D-A` produced `12/12` identical normalized DNF rules and identical SIED/benign metrics. Thus, KG integration provided **joint (`BOTH`) provenance and higher `M3` compilation stability**, but **0 exclusive (`GRAPH_ONLY`) compiled predicates**.

## 4. Computational Cost ([FINAL01_COMPUTATIONAL_COST.json](file:///c:/CT502H/thesis-cti/docs/research_finalization/final01_comparative_evaluation/FINAL01_COMPUTATIONAL_COST.json))
- **37 Unique Persisted Responses** (`10` migrated E1 + `27` new E2; `2` reused responses not double-counted): **`10,200.622s` total inference latency** (`mean=275.692s`, `median=268.593s`, `min=122.937s`, `max=707.109s`), **`161,634` prompt tokens**, **`64,261` output tokens**, **`225,895` total tokens**.
- **Deterministic Baseline:** Measured strictly as `selection_plus_downstream_verification_and_compilation_latency_s` (`~0.016s` mean per cell, excluding upstream retrieval, candidate construction, and replay; `0.0` readings reflect coarse `time.monotonic()` resolution, not zero cost).
