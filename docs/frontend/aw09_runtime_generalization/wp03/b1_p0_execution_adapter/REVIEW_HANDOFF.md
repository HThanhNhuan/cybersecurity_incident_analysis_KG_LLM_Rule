# AW09-WP03-B1-P0 — Review Handoff

**Stop Gate:** `AW09_WP03_B1_P0_READY_FOR_HUMAN_AUTHORIZATION`
**Live Authorization:** `NOT_GRANTED`
**Default Runtime Projection:** `KG_V1`
**Continuation Budget:** `1/5 USED, 4/5 REMAINING`
**Deferred Scope:** `P03–P06: DEFERRED_NOT_AUTHORIZED`, `WP03-B1-P1: NOT_AUTHORIZED`

## 1. Review Package Contents (`AW09_WP03_B1_P0_EXECUTION_ADAPTER_REVIEW.zip`)

- `scripts/run_wp03_live_campaign.py` — `build_groq_execution_adapter`, durable WAL (`DISPATCH_RESERVED` + `DISPATCH_OUTCOME`), cumulative cap, `campaign_ledger.lock`, `_validate_dual_approvals`.
- `scripts/score_wp03_blind_eval.py` — `create_blinded_scoring_packet`, `compute_raw_score`, `score_blinded_submission`.
- `scripts/build_wp03_b1_p0_artifacts.py` — Offline reconciliation, manifest, mock execution trace, and timeout/resume trace generator.
- `tests/unit/test_wp03_b1_p0_execution_adapter.py` — B1-P0 execution adapter, WAL, cap, lock, dual-approval, and blind-eval unit tests.
- `tests/unit/test_wp03_b0_final_dispatch_preflight.py` — Updated B0 runner summary key assertions.
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_INPUT_RECONCILIATION.json`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_MOCK_EXECUTION_TRACE.json`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_TIMEOUT_AND_RESUME_TRACE.json`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_EXECUTION_READINESS_REPORT.md`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_AUTHORIZATION_AND_BUDGET_CONTRACT.md`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_HUMAN_AUTHORIZATION_FORM.md`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/TEST_EXECUTION_EVIDENCE.md`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/REVIEW_HANDOFF.md`
- `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/EVIDENCE_INTEGRITY_MANIFEST.json`

## 2. Companion Frozen Artifacts for Reviewer Inspection

- `docs/frontend/aw09_runtime_generalization/wp03/b0_final_dispatch_preflight/WP03_B0_FROZEN_CAMPAIGN_MANIFEST.json` (preserved unmodified)
- `docs/frontend/aw09_runtime_generalization/wp03/a_r1_dataset_integrity_and_campaign_freeze/AW09_WP03_A_R1_DATASET_INTEGRITY_AND_CAMPAIGN_FREEZE_REVIEW.zip` (preserved unmodified)

## 3. Proposed Live Execution Command (Not Executed)

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/run_01 `
  --mode live `
  --authorize-live `
  --authorization-manifest-sha256 57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2 `
  --human-approval-file <PATH_TO_SIGNED_HUMAN_APPROVAL_JSON> `
  --authorization-file <PATH_TO_SIGNED_AUTHORIZATION_RECORD_JSON>
```
