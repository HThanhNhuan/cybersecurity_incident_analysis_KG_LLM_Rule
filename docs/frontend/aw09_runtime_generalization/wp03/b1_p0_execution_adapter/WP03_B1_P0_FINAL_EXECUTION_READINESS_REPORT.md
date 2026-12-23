# AW09-WP03-B1-P0 — Final Execution Readiness Report

**Status:** `AW09_WP03_B1_P0_READY_FOR_HUMAN_AUTHORIZATION`
**Live Authorization:** `NOT_GRANTED`
**Default Runtime Projection:** `KG_V1`
**Continuation Budget:** `1/5 USED, 4/5 REMAINING`
**Deferred Scope:** `P03–P06: DEFERRED_NOT_AUTHORIZED`, `WP03-B1-P1: NOT_AUTHORIZED`

## 1. Executive Summary

AW09-WP03-B1-P0 closes all mandatory execution-boundary, durable budget, blind-scoring, and input-reconciliation requirements identified in the WP03-B0 review without dispatching any external LLM requests, accessing credentials, or modifying any frozen historical artifacts.

## 2. Mandatory Execution-Boundary Corrections Completed

### P0-01: Real `GroqProvider` Execution Adapter Wiring
- Added `build_groq_execution_adapter(...)` in `scripts/run_wp03_live_campaign.py` wiring `GroqProvider(model=model, timeout=timeout, max_retries=0, max_completion_tokens=max_completion_tokens, live_enabled=live_enabled, client=client, http_client=http_client)`.
- Enforces single-shot dispatch (`max_retries=0`, no automatic fallback) using `generate_with_telemetry(..., response_schema=LLMDetectionSpecificationDraft)`.
- Preserves `raw_provider_response` before `LLMDetectionSpecificationDraft.model_validate(...)` and `DetectionSpecification.from_draft(...)`.

### P0-02 & P0-03: Durable Write-Ahead Ledger (WAL), Cumulative Budget, & Concurrency Lock
- Implemented durable WAL in `campaign_ledger.jsonl`:
  - `DISPATCH_RESERVED` is written, flushed, and `os.fsync()`ed **before** calling the provider adapter.
  - `DISPATCH_OUTCOME` records `PROVIDER_AUTH_ERROR`, `RATE_LIMIT`, `TIMEOUT`, `MALFORMED_RESPONSE`, `TRANSPORT_ERROR`, `MODEL_ABSTENTION`, or `PROVIDER_RESPONSE_RECEIVED`.
- Cumulative budget enforcement across restarts: `remaining_budget = total_authorized_cap - len(reserved_ids)`.
- Uncertain/interrupted reservations (`reserved_ids - completed_ids`) are skipped on resume (`uncertain_interrupted_skipped`) and still consume budget, preventing silent double-dispatch.
- Rejects duplicate `planned_request_id` entries in the manifest and enforces an exclusive `campaign_ledger.lock` file lock.

### P0-04: Dual-Approval Fail-Closed Authorization Gate
- Implemented `_validate_dual_approvals(...)` requiring both:
  1. `human_approval_record` with `overall_status == "APPROVED"` and non-empty `researcher_approval_ref`.
  2. `authorization_record` with `live_authorization == "GRANTED"`, matching `campaign_id`, matching `campaign_manifest_sha256`, matching `approved_request_ids`, `total_authorized_cap`, `authorization_timestamp`, and `provider_config`.
- Default mode remains `dry-run` (0 dispatches).

### P0-05: Input Reconciliation & Prompt-Leakage Audit
- Audited all 32 frozen requests in `WP03_B1_P0_FINAL_INPUT_RECONCILIATION.json`:
  - `total_requests_checked`: `32`
  - `all_canonical_hashes_match`: `true`
  - `all_zero_leakage`: `true`
  - `quality_metadata_affects_serialized_prompts`: `false`
  - `quality_metadata_affects_observable_safety`: `false`
  - `historical_requests_preserved_unmodified`: `true`
  - `edge_id_serialized_in_prompt_limitation`: `true` (explicitly documented; historical requests untouched)
  - `persisted_quality_cases` (7): `TICKET-LLM-001`, `TICKET-ST2-002`, `TKT-8837`, `TKT-8838`, `TKT-8839`, `TKT-8840`, `TKT-8841`
  - `missing_persisted_quality_cases` (9): `TICKET-DEMO-FINAL-001`, `TICKET-LIVE-E2E-001`–`004`, `TICKET-LIVE-NEG-001`–`002`, `TICKET-LIVE-NET-001`, `TICKET-RC1-GEN-001`

### P0-06: Blinded Scoring & Strict Numeric Validation
- Upgraded `scripts/score_wp03_blind_eval.py`:
  - `create_blinded_scoring_packet(...)` strips `_ARM_LEAK_KEYS` and writes the unblinding key separately to `private_key_dir`.
  - `compute_raw_score(...)` returns `"NOT_EVALUATED"` for `None` or `"NOT_EVALUATED"` and raises `ValueError` on `NaN`, non-finite floats, or out-of-range inputs.

## 3. Offline Mock & Timeout/Resume Verification Traces

- `WP03_B1_P0_MOCK_EXECUTION_TRACE.json`: Verified offline adapter call (`model="openai/gpt-oss-20b"`, `max_completion_tokens=8192`), `DISPATCH_RESERVED` + `DISPATCH_OUTCOME` WAL persistence, and `dispatched_this_session=1`.
- `WP03_B1_P0_TIMEOUT_AND_RESUME_TRACE.json`: Verified `TIMEOUT` and `MODEL_ABSTENTION` handling across 2 attempts (`total_authorized_cap=2`), followed by resume session (`previously_reserved_attempts=2`, `dispatched_this_session=0`, `remaining_authorized_budget=0`, `total_provider_invocations=2`).
