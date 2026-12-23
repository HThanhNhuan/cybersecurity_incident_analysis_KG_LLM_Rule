# WP03 — Human Adjudication Readiness Package

## 1. Frozen Reviewer Package Components

- **Frozen Scoring Rubrics:**
  - [WP03_A_TWO_LEVEL_EVALUATION_RUBRIC.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/a_scientific_experiment_readiness/WP03_A_TWO_LEVEL_EVALUATION_RUBRIC.md)
  - [WP03_A_R1_OPERATIONAL_SCORING_RUBRIC.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze/WP03_A_R1_OPERATIONAL_SCORING_RUBRIC.md)
- **Frozen Scoring Formula (`RawScore`):** `clip(0.20*T + 0.15*L + 0.30*P + 0.15*C + 0.20*G - 0.10*U, 0, 1)` implemented in [score_wp03_blind_eval.py](file:///c:/CT502H/thesis-cti/scripts/score_wp03_blind_eval.py).
- **Independent Ground-Truth Status:** [WP03_A_R1_INDEPENDENT_GROUND_TRUTH_STATUS.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze/WP03_A_R1_INDEPENDENT_GROUND_TRUTH_STATUS.json) — all `16/16` cases remain `DRAFT_PENDING_HUMAN_REVIEW`.
- **Blinded Evaluation Packets (16 Pairs):** [WP03_LOCAL_BLIND_EVALUATION_PACKET.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/WP03_LOCAL_BLIND_EVALUATION_PACKET.json) (sanitized `ARM_A` / `ARM_B`, zero arm-identifying IDs or paths; unblinding keys isolated in `docs/frontend/aw09_runtime_generalization/wp03/local_paired_campaign/blind_eval_private_keys/`).

## 2. Exact Fields Requiring Researcher Adjudication

No `RawScore` or gold labels have been fabricated. The researcher must adjudicate:
1. **Ground-Truth Confirmation (`16/16` incidents):** Approve or revise draft ground truth (`DRAFT_PENDING_HUMAN_REVIEW` -> `APPROVED`).
2. **Blinded Level 1 Rubric Components (`32` arms across `16` pairs):** Assign `T` (technique), `L` (log source `{0,1}`), `P` (predicates), `C` (condition `{0,1}`), `G` (grounding), and `U` (unsupported penalty) for `ARM_A` and `ARM_B`.
3. **KG-Exclusive Semantic Relevance (`5` pairs):** Adjudicate `kg_exclusive_relevant_by_adjudication` (currently `"NOT_AVAILABLE"`), especially for `TKT-8840`, `TKT-8839`, and `TICKET-RC1-GEN-001` where M3 cited KG-exclusive evidence.
4. **Abstention Scoring (`LOC-13-M3` / `TICKET-LIVE-E2E-003`):** Adjudicate `MODEL_ABSTENTION` under the frozen operational rubric.
