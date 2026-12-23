# AW09-WP03 — Amended Live Execution Plan & Operational Quota Policy (A08)

> **DO NOT EXECUTE** until the researcher explicitly signs a revised live authorization bound to amended manifest SHA-256 `ae472d668df9071c51537ee9f1e9a407b267316bdde075cfe9398c484407af6f`.

## 1. Operational Quota Policy

- Only **one** provider request may be in flight at a time.
- Do **not** dispatch `M2` and `M3` immediately back-to-back.
- Apply quota checks between **every individual request**, not merely between incident pairs.
- Respect provider-reported rate-limit reset information when available.
- If reliable reset telemetry is unavailable, wait a conservative minimum of **65 seconds** after the preceding request finishes, subject to researcher confirmation of available quota.
- Stop immediately on authentication failure, rate limit (`RATE_LIMIT` / `QUOTA_EXHAUSTED`), authorization mismatch, or integrity failure. Zero automatic retry, fallback, or repair.

## 2. First Planned Request (Verified Against Amended Manifest)

- **Planned Request ID:** `REQ-R1-02-M3`
- **Incident:** `TKT-8841` (`M3`)
- **Effective `max_completion_tokens`:** `2,176`
- **Estimated Input (with schema & wrapper):** `5,468`
- **Estimated Combined Allowance:** `7,644`
- **Estimated TPM Headroom (vs 8,000):** `356`

## 3. Proposed Future First-Request PowerShell Command (NOT EXECUTED)

```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py `
  --manifest docs/frontend/aw09_runtime_generalization/wp03/pair_specific_protocol_amendment/WP03_PAIR_SPECIFIC_AMENDED_CAMPAIGN_MANIFEST.json `
  --out-dir docs/frontend/aw09_runtime_generalization/wp03/b1_p1_live_execution/session_01/request_01 `
  --mode live `
  --authorize-live `
  --authorization-manifest-sha256 ae472d668df9071c51537ee9f1e9a407b267316bdde075cfe9398c484407af6f `
  --human-approval-file docs/frontend/aw09_runtime_generalization/wp03/researcher_sign_off/human_approval.json `
  --authorization-file <PATH_TO_SIGNED_AMENDED_AUTHORIZATION_JSON> `
  --session-max-dispatches 1
```
