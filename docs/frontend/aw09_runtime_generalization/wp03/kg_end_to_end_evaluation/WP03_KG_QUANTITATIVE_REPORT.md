# WP03 — Knowledge Graph End-to-End Quantitative Report

All figures below are computed directly from [WP03_KG_QUANTITATIVE_RESULTS.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/kg_end_to_end_evaluation/WP03_KG_QUANTITATIVE_RESULTS.json) and the six linked analytical CSVs (`0` new inference calls).

---

## 1. Direct Answers to the Core Evaluation Questions

1. **What exactly does KG add to each Security Ticket analysis?**
   - In the 16-pair baseline, KG changed the serialized context in **`12/16` (`75.0%`)** pairs (`4/16` had identical contexts because the behavioral linker discovered `0` graph evidence or relations).
   - KG added `KG_ONLY` evidence in **`5/16` (`31.25%`)** pairs (`6` items total), graph relations in **`12/16` (`75.0%`)** pairs (`1`–`8` relations), and evidence replacement in **`8/16` (`50.0%`)** pairs (`5` with `KG_ONLY`, `3` via ranking/fusion without `KG_ONLY`).
2. **What does the LLM actually use from KG?**
   - Among the `5` pairs exposed to KG-exclusive evidence, M3 cited KG-exclusive IDs in **`3/5` (`60.0%`)** pairs (`4/6` items = **`66.7%`**).
   - In the `GSEL-POS-01` controlled feasibility pair, M3 cited **`0`** KG-exclusive IDs in structured output (`attack_techniques: []`, `"T1059.001"` in prose only).
3. **How does the Detection Specification change?**
   - All `16/16` baseline pairs differed in selections/conditions and `8/16` differed in ATT&CK mappings — **including all `4/16` identical-context pairs**, proving stochastic LLM variance is a major confounder on raw specs.
4. **Does KG reduce verification errors?**
   - **No measurable reduction observed** (`15` evaluable pairs, `1` abstention pair excluded):
     - `C0` violations (`M3 - M2`): M2 fewer `4`, equal `8`, M3 fewer `3`, mean diff `+0.0667`.
     - `DetectionSpecValidator` messages (`M3 - M2`): M2 fewer `4`, equal `6`, M3 fewer `5`, mean diff `-0.0667`.
     - Both arms had `0/16` acceptance because all 32 frozen requests lacked authoritative observed telemetry.
5. **Does KG increase verified Sigma rule generation?**
   - **No:** Baseline compilation yield is `0/16` (M2) vs `0/16` (M3). Controlled feasibility recovery compilation yield is `1/1` (M2) vs `1/1` (M3).
6. **Does KG improve detection effectiveness?**
   - **Not established:** Baseline replay is `NOT_EVALUATED` (`0/32` compiled). Controlled feasibility replay (`case_01_powershell_encoded`, `SGD212_001` excluded) yielded **identical** metrics for M2 and M3 (`TP=2, FP=0, TN=3, FN=0`, `Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`, `coverage=5/14`).
7. **Which claims are supported by current evidence?**
   - Local `gpt-oss:20b` executes reliably (`32/32` HTTP `200`, mean prompt `+264.69` tokens, mean generated `-444.5` tokens, mean wall `-54.91` s for M3 vs M2).
   - KG enriches `75%` of contexts and is cited in `60%` of KG-exposed pairs.
   - Grounded Predicate Selection + `deterministic_v1` achieves end-to-end `VERIFIED_AND_COMPILED` + `pySigma PASS` on a controlled synthetic pair.
8. **Which claims require further evaluation?**
   - Level 1 raw specification quality differences (`RawScore` pending human adjudication across the `16` baseline pairs).
   - Whether KG improves generalized detection effectiveness on independent, unseen attack variants.
