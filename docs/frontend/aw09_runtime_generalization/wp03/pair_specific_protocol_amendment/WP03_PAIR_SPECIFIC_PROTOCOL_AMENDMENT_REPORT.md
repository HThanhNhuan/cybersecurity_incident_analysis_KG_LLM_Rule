# AW09-WP03 — Approved Pair-Specific Protocol Amendment Report

**Stop Gate:** `AW09_WP03_PAIR_SPECIFIC_AMENDMENT_READY_FOR_REVISED_LIVE_AUTHORIZATION`
**Researcher Adjudication:** `APPROVED` (`WP03-RESEARCHER-SIGNOFF-001`)
**Researcher Protocol Amendment:** `APPROVED` (`WP03-AMENDMENT-SIGNOFF-001`)
**Original Authorization:** `SUPERSEDED_FOR_ACTIVE_EXECUTION`
**Revised Live Authorization:** `NOT_GRANTED`
**Full Cohort:** `16` incidents | **Planned Requests:** `32` | **Approved Pair Budgets:** `16`
**Reserved Attempts:** `0` | **External LLM Dispatches:** `0` | **Credential Accesses:** `0` | **Provider Connectivity Tests:** `0`
**Remaining Logical Campaign Budget:** `32` | **Default Runtime Projection:** `KG_V1`
**Historical Continuation Budget:** `1/5 USED, 4/5 REMAINING` | **P03–P06:** `DEFERRED_NOT_AUTHORIZED`
**WP03-B1-P1 Revised Live Execution:** `NOT_AUTHORIZED`

## 1. Original Campaign Integrity & Eligibility Reconciliation (A01–A02)

- Verified original manifest (`57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2` canonical, `3722a98cd9affd75939e402484ed38493ab4cc4cde46a5a091e106b08cc82a9c` raw) and adjudication recommendations (`634765162ebba97e7424ab2a9b9bb317054cb5a0ae9a5eaea7c3ee4b6fd526b5`) with `0` WP03 reservations or dispatches.
- Corrected prior pairwise report eligibility defect in `WP03_METRIC_ELIGIBILITY_RECONCILIATION.json`: the `7` provisional potential full-`RawScore` cases are **`GT-10` through `GT-16`** (`TICKET-ST2-002`, `TICKET-LIVE-E2E-001`..`004`, `TICKET-DEMO-FINAL-001`, `TICKET-RC1-GEN-001`, all in Partition B), matching `WP03_B0_FINAL_METRIC_ELIGIBILITY.json`.

## 2. Pair-Specific Completion Policy & Reconciled Quota Totals (A03–A04)

- Applied `pair_completion_budget = floor_128(8000 - max(M2_input, M3_input) - 256)` across all `16` pairs (`1,536`–`4,224` tokens; identical for `M2` and `M3` within every incident).
- Reconciled campaign totals (`WP03_QUOTA_TOTALS_RECONCILIATION.json`):
  - Prompt-only input estimate: `116,649`
  - Estimated input including schema & wrapper: `163,881`
  - Total approved completion-token allowance: `77,824`
  - Total combined campaign allowance: `241,705` (**Window 1** [10 cases / 20 requests]: `151,867`; **Window 2** [6 cases / 12 requests]: `89,838`).
  - Historical `margin = 512` reconciliation (not approved): Window 1 `146,747`, Window 2 `86,766`, Campaign `233,513`.

## 3. Amended Manifest & Minimal Execution Binding (A05–A07)

- Created append-only `WP03_PAIR_SPECIFIC_AMENDED_CAMPAIGN_MANIFEST.json` (canonical SHA-256: `ae472d668df9071c51537ee9f1e9a407b267316bdde075cfe9398c484407af6f`, raw SHA-256: `602df3ed0444c555903d889827a6fc798bc1b891549f32ab592e812c3c06933d`), preserving all `32` frozen request artifacts unmodified.
- Updated `scripts/run_wp03_live_campaign.py` to resolve and strictly validate per-request `effective_max_completion_tokens` (equality with `case_completion_budgets`, `M2 == M3`, no `8192` fallback, `effective_execution_fingerprint` verification), bind `max_completion_tokens` into `GroqProvider`, preserve it in WAL telemetry, and block the superseded original `8192` manifest for active live execution via `ACTIVE_AMENDMENT.json`.
- Created fail-closed `authorization_record.amended.pending.json` (`live_authorization: "NOT_GRANTED"`, `authorization_timestamp: null`).

## 4. Scientific Limitations (A10)

- Exploratory paired experiment under provider resource constraints; cross-incident outcome differences may correlate with incident complexity and pair-specific completion budgets (`1,536`–`4,224`).
- Historical `2,092`/`2,632` completion usages are observations, not proven minimums; smaller budgets may cause truncation or incomplete reasoning; `openai/gpt-oss-20b` reasoning tokens are not separately metered unless exposed by provider telemetry.
- All `16` cases will be preserved regardless of outcome, with `finish_reason`, truncation, verification rejection, and provider failure reported separately.
