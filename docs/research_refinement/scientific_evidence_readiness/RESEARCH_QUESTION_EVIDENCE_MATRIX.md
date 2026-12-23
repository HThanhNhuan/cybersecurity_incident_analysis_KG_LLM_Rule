# Research Question Evidence Matrix

## RQ1: How effectively can LLMs extract cybersecurity-relevant information from security incident descriptions?
- **Available Evidence:** Historical Task 01/02 audits (`TASK01_OFFLINE_COMPARISON.csv`, `TASK02_OFFLINE_COMPARISON.csv`) + E2 `identified_requirements` in 22 live/reused responses.
- **Supported Conclusion:** The LLM accurately binds ticket spans to `OBS_*` and `Rxx` in 20/22 Batch 01–02 cells (`0` invalid reference IDs in E2).
- **Unsupported / Missing Evidence:** No standalone E2 precision/recall benchmark of LLM extraction vs human-annotated gold requirement spans, and no controlled no-LLM extractor comparison in E2.

## RQ2: How does Knowledge Graph integration influence retrieval and utilization of cybersecurity knowledge?
- **Available Evidence:** `TASK03I_C_KG_ATTRIBUTION_RECONCILIATION.csv` (frozen 48/48) + `KG_AVAILABILITY_UTILIZATION_CONTRIBUTION.csv` (31/48 E2 checkpoints).
- **Existing Metrics (E2 31 ckpts):** M3 retrieved `25` `GRAPH_DISCOVERED` references (`2` `GRAPH_ONLY` candidates, `9` `BOTH` candidates), yet **LLM `Gxx` citations = `0`** and **compiled `GRAPH_ONLY` predicates = `0`**.
- **Supported Conclusion:** KG retrieval increases reference and candidate availability in M3.
- **Unsupported / Missing Evidence:** **KG utilization (`0` citations) and incremental detection benefit (`0` graph-only compiled predicates) are NOT established.** Completing Batch 03–04 will finalize the 48-cell count, though current evidence already shows M3 does not utilize graph-exclusive predicates.

## RQ3: To what extent can the proposed methodology generate valid, evidence-grounded, and behaviorally consistent Sigma rules?
- **Available Evidence:** 31/48 E2 checkpoints (`20` compiled valid rules, `9` valid preflight abstentions, `2` genuine rejections caught by C0/E2).
- **Supported Conclusion:** The E2 methodology (`C0` + `verify_task03j_e2_behavioral_completeness`) reliably enforces structural grounding, pySigma validity, and objective-to-DNF consistency.
- **Missing Evidence:** Remaining `17` live requests (`Batches 03–04`) needed for full 48-cell paired coverage, plus researcher semantic sign-off (`PENDING_RESEARCHER_REVIEW`).

## RQ4: How effective are generated rules in identifying malicious activities, generalizing to unseen behavioral variants, and minimizing false positives?
- **Available Evidence:** Provisional replay metrics on 31/48 checkpoints (`M2_A`: F1=85.71%, `M3`: F1=73.68%, `M2_B`: F1=85.71%; benign FP observed on `pub_05` and `syn_01`).
- **Missing Evidence:** Complete 48-cell paired replay (`17` remaining calls) required before any final cross-configuration comparison or generalization claim. **Additional inference IS genuinely necessary to finish the 48-cell E2 benchmark.**
