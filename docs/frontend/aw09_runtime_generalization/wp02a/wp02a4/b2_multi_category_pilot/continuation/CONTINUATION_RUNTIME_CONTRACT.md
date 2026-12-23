# AW09-WP02A.4-B2 — Quota-Aware Single-Case Continuation Runtime Contract

## 1. Scope & Preservation Invariants

- **Continuation Runner:** `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/continuation/run_quota_aware_continuation.py`
- **Eligible Slots:** `P02`, `P03`, `P04`, `P05`, `P06` only.
- **Excluded / Preserved Slots:**
  - `P01` (`TICKET-LIVE-E2E-005`, `rule_id = 2155fea5-2568-47d7-bc4f-b60901b10325`) is **preserved untouched** as `LIVE_RULE_READY_RECORDED`.
  - `N01` (`PILOT-B2-N01-EXCLUSION`) is **preserved untouched** as `BLOCKED_NEGATIVE_CONTROL`.
- **Preserved Original Pilot Artifacts:**
  - Original run ID: `run_20261204T085930Z_c3607b`
  - Original result JSON: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/live_runs/run_20261204T085930Z_c3607b/LIVE_MULTI_CATEGORY_PILOT_RESULT.json` (`51815` bytes, SHA-256 `50a353cb276631c830fc22e0d1c3d66441e26e2415e3a2c54c45769cb4c91448`)
  - Original staging DB: `C:\Users\Legion\AppData\Local\Temp\wp02a4_b2_mc_pilot_5e74229d_4w6mhzs8\pilot_staging.db` (`1232896` bytes, SHA-256 `b33aaac80b330f2977f8a2593eea6ff0be61627ac22cd38f27e0b4f5b5d5cbb6`)
  - Original HTTP `429` outcomes for `P02`–`P06` are preserved in the original result JSON and staging DB.
  - `run_multi_category_pilot.py`, production code, `911/911` protected artifacts, and `10/10` historical live evidence files are unmodified.

## 2. Budget, Initialization Marker & Concurrency Enforcement

- **Persistent Ledger & Marker:**
  - `continuation_budget_ledger.json` + `continuation_budget_ledger.campaign_marker.json` + `continuation_budget_ledger.lock`
  - Protected by `msvcrt.locking(..., msvcrt.LK_NBLCK, 1)` + `threading.Lock()` + atomic `os.replace(...)` + SHA-256 integrity checksums (`ledger_sha256` and `marker_sha256`).
  - `initialize()` refuses to overwrite an existing ledger (`LEDGER_ALREADY_EXISTS`), refuses reinitialization if the campaign marker exists (`CAMPAIGN_ALREADY_INITIALIZED_LEDGER_MISSING`), and refuses if prior `continuation_runs/run_*` evidence exists (`CAMPAIGN_EVIDENCE_EXISTS_LEDGER_MISSING`). Unexpected ledger loss requires manual reviewer recovery.
  - Validates `campaign_id`, `original_pilot_run_id`, `eligible_slots`, `max_dispatches`, `used_dispatches == len(reserved_slots)`, and every reservation entry's required keys and status.
- **Hard Caps:**
  - `MAX_CONTINUATION_DISPATCHES = 5` across the continuation campaign; maximum `1` dispatch per slot (`P02`–`P06`).
  - `max_primary = 1`, `max_repair = 0`, `max_retry = 0` (`LedgerBackedBudgetGuard`); no `--reset`, `--force-rerun`, or `allow_fallback`.

## 3. Human-Authorization Boundary & Mode Isolation

- CLI accepts exactly one mutually exclusive mode (`--init-ledger`, `--preflight-only`, `--status`, `--execute-live`), and `--case-slot` is permitted only with `--execute-live`.
- `execute_single_continuation_case(..., allow_live_groq_network=True)` requires a process-sealed `HumanAuthorizationContext` (bound via HMAC to `slot`, `invocation_nonce`, `EXECUTE_<SLOT>`, `QUOTA_READY`, `SIGMAGEN_HUMAN_LIVE_PILOT_CONFIRM=YES_EXECUTE_MULTI_CATEGORY_PILOT`, `SIGMAGEN_QUOTA_READY_CONFIRM=YES_QUOTA_AVAILABLE`) verified **before** credential access or transport dispatch.
- Live execution rejects injected `provider_factory`, alternate `ledger_path`, or custom `staging_root`/`out_dir` (`UNSAFE_LIVE_OVERRIDE`). Offline mock execution requires `provider_factory` and keeps `_offline_network_guard(enabled=True)` active.

## 4. Outcome Classification, Exit Codes & Post-Execution Integrity

- **Exit Codes:**
  - `0`: Verified `RULE_READY` (`COMPLETED_RULE_READY`, or successful non-live command)
  - `1`: Case-level failure (`REJECTED_JSON_GENERATION`, `REJECTED_SEMANTIC`, `REJECTED_COMPILER`, `FAILED_TIMEOUT_OR_UNCERTAIN`, `FAILED_*`)
  - `2`: HTTP `429` rate-limit rejection (`HTTP_429_QUOTA_EXHAUSTED`, stops immediately without retry)
  - `3`: Fatal provider authentication/configuration rejection (`FAILED_FATAL_AUTH` on HTTP `401`/`403`, `FAILED_FATAL_CONFIG` on HTTP `400`) — sets `campaign_halted = True` in the ledger and blocks all subsequent dispatches until a separate reviewer decision (`CAMPAIGN_HALTED_FATAL_PROVIDER_REJECTION`)
  - `4`: Integrity, budget, ledger, or human-authorization violation (`ContinuationFatalError`)
- **Pre- and Post-Execution Integrity:** Verifies `911/911` protected artifacts, `10/10` historical evidence files, original live pilot JSON & DB, and locked runtime files (`run_multi_category_pilot.py`, `PILOT_CASE_MANIFEST.json`, `CURRENT_RUNTIME_CONFIGURATION.json`, `REQUEST_FINGERPRINT_MANIFEST.json`) before and after execution, recording `post_execution_integrity` even on failure.
- **Separate Denominators & Scope:** Original pilot `1/6` `RULE_READY` (`P01`) + `5/6` `HTTP_429` (`P02`–`P06`) + `N01` `BLOCKED_NEGATIVE_CONTROL`; continuation campaign `0` to `5` eligible slots (`P02`–`P06`, unexecuted slots `NOT_EXECUTED`). Scope: `MULTI_CATEGORY_INTEGRATION_DIAGNOSTIC_ONLY` (`scientific_cohort_eligible = false`).
