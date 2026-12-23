# WP03 Local Paired Campaign — Thesis Results and Limitations

**Campaign:** `WP03_LOCAL_GPTOSS20B_PAIRED_M2_VS_M3_V1` (`gpt-oss:20b`, local Ollama MXFP4)  
**Deliverable Scope:** Level 1 raw generation, verification failure diagnosis, paired KG contribution, and blinded evaluation preparation (`0` new inference calls).

## 1. Explicit Separation of Evaluation Dimensions

1. **Execution Success (`32/32`):** All 32 requests across 16 M2/M3 pairs completed with HTTP `200`, `done_reason: "stop"`, `0` token exhaustions, and full raw/ledger preservation.
2. **Raw LLM Generation Quality (`31/32` structured proposals, `1/32` abstention):** `31/32` responses produced schema-valid `DetectionSpecification` drafts with valid `condition` syntax; `1/32` (`LOC-13-M3`) explicitly abstained (`selection_conditions: []`) due to absent telemetry schema. Semantic quality of Level 1 proposals requires human adjudication via [WP03_LOCAL_BLIND_EVALUATION_PACKET.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_BLIND_EVALUATION_PACKET.json).
3. **Verification Success (`0/32`):** `31/32` were `VERIFICATION_REJECTED` and `1/32` was `MODEL_ABSTENTION`. Rejection was driven by a combination of **input grounding insufficiency**, **model-generated errors**, and **verifier/schema strictness** — verification rejection alone does not establish semantic incorrectness.
4. **KG Utilization:** Observable in prompt/context changes (`12/16` pairs) and KG-exclusive citations (`4/6` serialized KG-exclusive items cited across `3/5` pairs), but confounded on `4/16` identical-context pairs by stochastic LLM variance.
5. **Downstream Detection Effectiveness (`NOT_EVALUATED`):** `0/32` compiled to Sigma YAML (`compiler_invoked: false`) and `replay_effectiveness` is `NOT_EVALUATED` across all 32 requests.

## 2. Verification Failure Analysis (Task 2 — `PASS`)

Full request- and violation-level breakdown is in [WP03_LOCAL_VERIFICATION_FAILURE_ANALYSIS.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_VERIFICATION_FAILURE_ANALYSIS.csv).

- **C0 Verifier (`c0_verification`):** `INCOMPATIBLE_SCHEMA` (`29` requests, `45` violations), `UNSUPPORTED` (`2` requests, `2` `NO_ATOMIC_PREDICATE_SUPPORT` violations, plus `1` `CITED_EVIDENCE_NOT_ADMITTED` violation), `None` (`1` abstention).
- **Spec Validator (`spec_validator`):** `NEEDS_REVISION` (`30` requests), `REJECTED` (`1` request), `None` (`1` abstention). Message counts across the 31 non-abstaining requests:
  - **Input grounding limitations:** `MISSING_AUTHORITATIVE_REQUIRED_FIELDS` (`31` messages across `31` requests), `MISSING_AUTHORITATIVE_LOG_SOURCE` (`31` messages across `31` requests).
  - **Model-generated errors:** `TOP_LEVEL_EVIDENCE_INCONSISTENCY` (`20` messages), `CLAIM_SUPPORT_MISMATCH` (`10` messages), `UNSUPPORTED_ATTACK_MAPPING` (`7` messages across `T1059.001` [2], `T1177` [1], `T1537` [1], `T1071.001` [1], `T1027.001` [1], `T1059.003` [1]), `UNKNOWN_EVIDENCE_ID` (`6` messages), `CONTRADICTORY_CONDITIONS` (`1` message on field `status`), `LOG_SOURCE_MISSING_IDENTIFYING_FIELDS` (`1` message).

## 3. Paired KG Contribution Analysis (Task 3 — `PASS`)

Full 16-pair matrix is in [WP03_LOCAL_PAIRED_KG_CONTRIBUTION.csv](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_PAIRED_KG_CONTRIBUTION.csv).

- **Identical-Context Pairs (`4/16`: `TKT-8838`, `TICKET-LIVE-NET-001`, `TICKET-LIVE-NEG-001`, `TICKET-LIVE-NEG-002`):** `0` KG-exclusive items, `0` graph relations, `m2_admitted == m3_admitted`. Output differences (e.g., M2 citing `T1071.001` on `TICKET-LIVE-NET-001` and `T1027.001` on `TICKET-LIVE-NEG-001` while M3 omitted `attack_techniques`) reflect **stochastic LLM generation variance**, not KG contribution.
- **Changed-Context Pairs (`12/16`):**
  - `5` pairs serialized KG-exclusive (`KG_ONLY`) evidence (`TKT-8841` [1], `TKT-8840` [1], `TKT-8839` [2], `TICKET-ST2-002` [1], `TICKET-RC1-GEN-001` [1]).
  - `3` of those `5` pairs (`TKT-8840` [1/1], `TKT-8839` [2/2], `TICKET-RC1-GEN-001` [1/1]; `4/6` items total) cited KG-exclusive evidence in the M3 raw candidate; `2` pairs (`TKT-8841`, `TICKET-ST2-002`) did not.
  - `3` pairs with `0` `KG_ONLY` items (`TICKET-LLM-001` [2/2], `TICKET-LIVE-E2E-002` [3/3], `TICKET-LIVE-E2E-004` [2/2]) still had admitted-evidence replacement (`added/removed > 0`) due to KG-assisted ranking/fusion within the top-K window.

### Illustrative Case Studies
- **Positive KG-Citation Case (`TKT-8840`):** M3 received 1 KG-exclusive item (`e799d6a0-51f4-5035-b308-32afa80cb86c`) and 2 graph relations, and cited it across ATT&CK mapping (`T1059.001`), selections, and top-level `evidence_ids`, expressing parent-child process structure more explicitly than M2 (both rejected by A5.5 verifier; semantic support pending human adjudication).
- **Negative / Non-Utilization Case (`TKT-8841` & `TICKET-LIVE-NET-001`):** On `TKT-8841`, M3 received 1 KG-exclusive item and 2 graph relations (`DETECTS`, `EVIDENCE_REFERS_TO`) but cited `0` KG-exclusive items and omitted structured ATT&CK mappings. On `TICKET-LIVE-NET-001`, M2 and M3 had identical contexts yet diverged in ATT&CK output due to stochastic variance.
- **Abstention Case (`LOC-13-M3` / `TICKET-LIVE-E2E-003` M3):** M3 emitted `selection_conditions: []` (`MODEL_ABSTENTION`), explicitly stating in `limitations`: *"No telemetry schema defined; rule cannot be implemented until a log source is available."*

## 4. Level 1 Blinded Evaluation & Pending Human Adjudication (Task 4 — `PARTIAL_PENDING_HUMAN_ADJUDICATION`)

- Audited and fixed [score_wp03_blind_eval.py](file:///c:/CT502H/thesis-cti/scripts/score_wp03_blind_eval.py) (`build_local_pair_evaluation_packet` and `_ARM_LEAK_KEYS`) to count component-level citations independently, preserve `"UNKNOWN"` for missing KG lineage, avoid substituting `gate_passed` for per-evidence semantic support, and strip `local_request_id`, `source_planned_request_id`, and file-path leaks from blinded arms.
- Generated [WP03_LOCAL_BLIND_EVALUATION_PACKET.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_BLIND_EVALUATION_PACKET.json) (`16` blinded pairs; unblinding keys isolated in `blind_eval_private_keys/`).
- **Pending Human Adjudication:** Because [WP03_A_R1_INDEPENDENT_GROUND_TRUTH_STATUS.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze/WP03_A_R1_INDEPENDENT_GROUND_TRUTH_STATUS.json) has `all_status: "DRAFT_PENDING_HUMAN_REVIEW"`, primary `RawScore` remains `NOT_EVALUATED_PENDING_HUMAN_ADJUDICATION` until a human reviewer: (1) confirms draft ground truth for all 16 incidents, (2) scores blinded `ARM_A` vs `ARM_B` rubric components `(T, L, P, C, G, U)`, (3) adjudicates semantic relevance of KG-exclusive citations, and (4) adjudicates `LOC-13-M3` abstention under the frozen rubric.
