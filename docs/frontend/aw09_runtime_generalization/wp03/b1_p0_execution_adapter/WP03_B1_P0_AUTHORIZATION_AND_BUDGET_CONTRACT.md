# AW09-WP03-B1-P0 — Authorization and Budget Contract

**Campaign ID:** `WP03_B_PAIRED_M2_VS_M3`
**Manifest File:** `docs/frontend/aw09_runtime_generalization/wp03/b1_p0_execution_adapter/WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json`
**Manifest SHA-256:** `57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2`
**Current Live Authorization:** `NOT_GRANTED`

## 1. Frozen Provider Configuration

- **Provider:** `groq`
- **Model:** `openai/gpt-oss-20b`
- **Effective Timeout:** `45.0` seconds (configured on `GroqProvider` / `httpx.Client`)
- **Max Completion Tokens:** `8192`
- **Automatic Retries:** `false` (`max_retries=0`)
- **Automatic Fallback:** `false`

## 2. Hard Budget Cap & Write-Ahead Accounting

- **Maximum Authorized Dispatches (`max_authorized_dispatches`):** `32` (16 paired cases × 2 arms: `M2`, `M3`).
- **Cumulative Enforcement:** `total_reserved_attempts = len(reserved_ids)` across all sessions in `campaign_ledger.jsonl`.
- **Remaining Budget:** `remaining_authorized_budget = max(0, total_authorized_cap - total_reserved_attempts)`.
- **Pre-Dispatch Reservation:** Every attempt writes and `fsync`s `DISPATCH_RESERVED` before invoking the provider. A crashed or interrupted attempt still counts against `total_authorized_cap` and is skipped on resume (`uncertain_interrupted_skipped`) to prevent duplicate billing or unrecorded dispatches.

## 3. Dual-Approval Gate Requirements

Live mode (`--mode live --authorize-live`) fails closed unless all conditions hold:
1. `--authorization-manifest-sha256` matches the SHA-256 of the target manifest file.
2. `--human-approval-file` contains `overall_status == "APPROVED"` and a non-empty `researcher_approval_ref`.
3. `--authorization-file` contains:
   - `live_authorization == "GRANTED"`
   - `campaign_id == "WP03_B_PAIRED_M2_VS_M3"`
   - `campaign_manifest_sha256` matching the manifest SHA-256
   - `approved_request_ids` matching the manifest request IDs
   - `total_authorized_cap` (`<= 32`)
   - `authorization_timestamp`
   - `provider_config` matching the frozen configuration
4. `campaign_ledger.lock` is acquired exclusively.
