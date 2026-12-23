# WP03 — Final Knowledge Graph Contribution Report

## 1. Frozen 16-Pair Local Baseline (`WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1`)

Source: [WP03_LOCAL_PAIRED_KG_CONTRIBUTION.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_PAIRED_KG_CONTRIBUTION.csv)

- **Identical-Context Pairs (`4/16`):** `TKT-8838`, `TICKET-LIVE-NET-001`, `TICKET-LIVE-NEG-001`, `TICKET-LIVE-NEG-002` had `0` KG-exclusive items and `0` graph relations (`NO_GRAPH_EVIDENCE_OR_RELATIONS_DISCOVERED_BY_BEHAVIORAL_LINKER`). Any M2/M3 output differences on these 4 pairs reflect **stochastic LLM variance**, not KG contribution.
- **Changed-Context Pairs (`12/16`):**
  - `5` pairs serialized KG-exclusive (`KG_ONLY`) evidence (`TKT-8841` [1], `TKT-8840` [1], `TKT-8839` [2], `TICKET-ST2-002` [1], `TICKET-RC1-GEN-001` [1]; `6` items total).
  - `3` of those `5` pairs (`TKT-8840` [1/1], `TKT-8839` [2/2], `TICKET-RC1-GEN-001` [1/1]; `4/6` items) cited KG-exclusive evidence in the M3 raw candidate; `2` pairs (`TKT-8841`, `TICKET-ST2-002`) did not.
  - `3` pairs with `0` `KG_ONLY` items (`TICKET-LLM-001`, `TICKET-LIVE-E2E-002`, `TICKET-LIVE-E2E-004`) exhibited admitted-evidence replacement via KG-assisted ranking/fusion.
- **Pending Adjudication:** Whether KG-exclusive citations improved Level 1 detection quality remains **`PENDING_HUMAN_ADJUDICATION`** (`0/32` compiled to Sigma YAML; replay `NOT_EVALUATED`).

## 2. Controlled Feasibility Pair (`GSEL-POS-01-M2` vs. `GSEL-POS-01-M3`)

- **Base Registry Parity:** Identical (`observed_predicates`: `pred_ba1f5799153c`, `pred_a3645bb7430c`; `registry_sha256`: `71869cf70b283289879a4666f6fbb74ef7c41638c4aad4014ad7a33351bb31d3`).
- **Condition & Predicate Parity:** Both M2 and M3 selected the exact same two predicates and equivalent AND conditions (`(pred_ba1f5799153c and pred_a3645bb7430c)` vs `pred_ba1f5799153c and pred_a3645bb7430c`).
- **Structured KG Contribution:** **Zero** (`M3` mentioned `"T1059.001"` in `detection_objective` prose only, emitted `attack_techniques: []`, and cited `0` KG-exclusive `evidence_ids`).
- **Replay Parity:** Identical confusion matrix (`TP=2, FP=0, TN=3, FN=0`, `5` indeterminate, `2` skipped, `2` boundary no-match).

**Conclusion:** Under current evidence, WP03 **does not** establish that KG enrichment improves downstream Sigma detection effectiveness; KG contribution is limited to context enrichment and raw Level 1 citation behavior on `3/5` KG-exclusive baseline pairs, pending human adjudication.
