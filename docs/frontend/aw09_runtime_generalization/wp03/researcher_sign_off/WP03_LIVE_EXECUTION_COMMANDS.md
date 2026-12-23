# AW09-WP03 — Proposed Live Execution Commands (For Future Researcher Use Only)

> **DO NOT EXECUTE** until the researcher explicitly signs a live `authorization_record.json` (`live_authorization: "GRANTED"`, valid `authorization_timestamp`, `total_authorized_cap: 32`, and all 32 `approved_request_ids`).

All sessions use the single canonical campaign state directory:
`docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/campaign_state/WP03_B_PAIRED_M2_VS_M3`

## Session 1 (Max 2 New Dispatches — Cumulative Ceiling 2)

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/session_01 `
  --mode live `
  --authorize-live `
  --authorization-manifest-sha256 57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2 `
  --human-approval-file docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json `
  --authorization-file <PATH_TO_SIGNED_AUTHORIZATION_RECORD_JSON> `
  --session-max-dispatches 2
```

## Session 2 (Max 8 New Dispatches — Cumulative Ceiling 10)

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/session_02 `
  --mode live `
  --authorize-live `
  --authorization-manifest-sha256 57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2 `
  --human-approval-file docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json `
  --authorization-file <PATH_TO_SIGNED_AUTHORIZATION_RECORD_JSON> `
  --session-max-dispatches 8
```

## Session 3 (Max 10 New Dispatches — Cumulative Ceiling 20)

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/session_03 `
  --mode live `
  --authorize-live `
  --authorization-manifest-sha256 57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2 `
  --human-approval-file docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json `
  --authorization-file <PATH_TO_SIGNED_AUTHORIZATION_RECORD_JSON> `
  --session-max-dispatches 10
```

## Session 4 (Max 12 New Dispatches — Cumulative Ceiling 32)

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/session_04 `
  --mode live `
  --authorize-live `
  --authorization-manifest-sha256 57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2 `
  --human-approval-file docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json `
  --authorization-file <PATH_TO_SIGNED_AUTHORIZATION_RECORD_JSON> `
  --session-max-dispatches 12
```
