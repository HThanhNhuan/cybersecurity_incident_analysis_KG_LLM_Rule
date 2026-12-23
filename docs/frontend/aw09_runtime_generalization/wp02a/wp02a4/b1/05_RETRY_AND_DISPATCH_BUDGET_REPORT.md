# AW09-WP02A.4-B1 — Retry and Dispatch-Budget Verification Report

**Work Package:** `AW09-WP02A.4-B1` (Offline Verification)

## 1. SDK Retry Suppression & Per-Attempt Accounting

- `GroqProvider._build_clients()` initializes `openai.OpenAI(..., max_retries=0)` so the OpenAI SDK never performs hidden background retries.
- `GroqProvider.max_retries` is bounded to `[0, 1]` (`max_attempts <= 2`).
- **Non-retryable (0 retries, verified):**
  - `401` -> `GroqAuthenticationError` (`call_count == 1`)
  - `403 / 404` -> `GroqPermissionDeniedError` (`call_count == 1`)
  - Quota/billing `429` -> `GroqQuotaError` (`call_count == 1`)
  - `400` / invalid JSON / schema mismatch -> `GroqMalformedResponseError` (`call_count == 1`, zero silent mode switching)
- **Transient retryable (max 1 retry, verified):**
  - Transient `429` -> `GroqRateLimitError` (`call_count == 2`, `Retry-After` capped at `<= 5.0s`)
  - Timeout -> `GroqTimeoutError` (`call_count == 2`)
  - `5xx` / connection error -> `GroqServerError` (`call_count == 2`)

## 2. Pilot-Wide Dispatch Budget Guard (`PilotDispatchBudgetGuard`)

- Implemented in `backend/detection_spec/groq_provider.py` with a `threading.Lock` protecting atomic slot reservation (`reserve_dispatch()`).
- Enforces `max_dispatches = 10` before any transport dispatch (covering primary, repair, and retry dispatches).
- Attempt #11 raises `GroqBudgetExceededError` (`error_code = "PILOT_DISPATCH_BUDGET_EXCEEDED"`, `execution_status = "NOT_DISPATCHED_CONFIG_ERROR"`).
- **Concurrency Verification (`test_pilot_dispatch_budget_guard_cap_and_concurrency`):** 15 concurrent worker threads across an 8-worker `ThreadPoolExecutor` yielded **10** granted slots and **5** fail-closed `GroqBudgetExceededError` rejections (`used_dispatches == 10`, `remaining_dispatches == 0`).
