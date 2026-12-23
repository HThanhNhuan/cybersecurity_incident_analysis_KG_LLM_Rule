# WP03-GT Human Adjudication Handoff

**Stop Gate:** `AW09_WP03_A_GT_READY_FOR_HUMAN_ADJUDICATION`  
**Authorization State:**
- `LIVE_AUTHORIZATION: NOT_GRANTED`
- `DEFAULT_RUNTIME_PROJECTION: KG_V1`
- `CONTINUATION_BUDGET: 1/5 USED, 4/5 REMAINING`
- `P03-P06: DEFERRED_NOT_AUTHORIZED`
- `WP03-B: NOT_AUTHORIZED`

## 1. Deliverables Included (`evaluation_only/wp03_a_gt_human_adjudication/`)

1. `WP03_GT_AUTHENTIC_INCIDENT_REVIEW_PACK.md`
2. `WP03_GT_CASE_LEVEL_ANNOTATION_DRAFTS.json`
3. `WP03_GT_HUMAN_ADJUDICATION_WORKSHEET.md`
4. `WP03_GT_SOURCE_PROVENANCE_MANIFEST.json`
5. `WP03_GT_METRIC_ELIGIBILITY_MATRIX.json`
6. `WP03_GT_DATASET_INDEPENDENCE_RECONCILIATION.md`
7. `WP03_GT_FINAL_OPERATIONAL_SCORING_RULES.md`
8. `WP03_GT_REQUEST_AND_LEAKAGE_RECONCILIATION.json`
9. `WP03_GT_HUMAN_APPROVAL_CHECKLIST.md`
10. `EVIDENCE_INTEGRITY_MANIFEST.json`
11. `REVIEW_HANDOFF.md`
12. `scripts/build_wp03_a_gt_adjudication_pack.py` & `tests/unit/test_wp03_a_gt_human_adjudication.py`
13. `AW09_WP03_A_GT_HUMAN_ADJUDICATION_REVIEW.zip`
14. Existing R1 archive preserved & returned: `docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze/AW09_WP03_A_R1_DATASET_INTEGRITY_AND_CAMPAIGN_FREEZE_REVIEW.zip`

## 2. Integrity Guarantees

- External LLM dispatches: `0`.
- Credential accesses: `0`.
- All case-level annotations remain `DRAFT_PENDING_HUMAN_REVIEW` (never marked approved on behalf of the researcher).
