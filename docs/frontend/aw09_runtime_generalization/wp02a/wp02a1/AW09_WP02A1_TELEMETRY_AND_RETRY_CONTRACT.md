# AW09-WP02A.1 Request-Scoped Telemetry & Bounded Retry Contract (`CHG-03`)

## 1. Schema & Request-Scoped Isolation

Defined in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py):

- **`ProviderExecutionTelemetry`** (immutable Pydantic `frozen=True, extra="forbid"`):
  - Correlation & Identity: `telemetry_schema_version`, `invocation_id` (unique UUIDv4 per invocation), `generation_run_id`, `invocation_purpose` (`SPEC_DRAFT`, `REPAIR_DRAFT`, `PROVIDER_SELECTION`).
  - Provider Classification: `provider_class`, `provider_vendor` (`gemini | openai | controlled | test | None`), `provider_mode` (`EXTERNAL_LIVE_PROVIDER | CONTROLLED_TEST_PROVIDER | NOT_AVAILABLE`).
  - Model Reporting: `requested_model` vs. `runtime_model` (populated strictly from response `modelVersion` or `response.model`; remains `None` when absent, **never** copied from `requested_model`).
  - Outcome & Verification: `execution_status` (`SUCCEEDED | FAILED | NOT_DISPATCHED_CONFIG_ERROR`), `external_execution_verified` (`True` only after an external HTTP/SDK response), `request_fingerprint_sha256`.
  - Attempt & Retry Accounting: `provider_request_id`, `attempt_count`, `attempt_outcomes: List[AttemptOutcomeRecord]`, `retry_reasons`, `timeout_seconds`, `http_status`.
  - Usage & Timing: `prompt_tokens`, `completion_tokens`, `total_tokens` (strictly `None` if unreported; never fabricated `0`), `latency_ms`, `started_at_utc`, `completed_at_utc`.
  - Error Classification: `error_category`, `sanitized_error_code`, `sanitized_error_message`.

- **Shared State Elimination:** `generate_with_telemetry(...)` uses strictly function-local accumulators (`attempt_outcomes`, `retry_reasons`, `runtime_model`, `inv_id`). Caught exceptions always carry `.telemetry` scoped strictly to that failing invocation so neither concurrent worker threads nor sequential calls after a previous success can inherit stale `last_metadata`.

---

## 2. Canonical Request Fingerprint (`compute_request_fingerprint`)

Computes SHA-256 over normalized compact JSON (`sort_keys=True, ensure_ascii=True`) containing:
`provider_vendor`, `requested_model`, `invocation_purpose`, `system_prompt`, `user_prompt`, canonicalized `response_schema`, `temperature`, and `max_output_tokens`. Secrets, API keys, HTTP headers, bearer tokens, and timestamps are strictly excluded.

---

## 3. Bounded Retry & Secret Redaction Policy

| Condition | Retries Allowed | Total Attempts | Behavior |
|---|---|---|---|
| Pre-dispatch config/safety failure (`LiveDisabled`, `KeyMissing`, `ModelMissing`, policy conflict) | `0` | `0` | Fails immediately; `execution_status="NOT_DISPATCHED_CONFIG_ERROR"` |
| Auth / Permission (`401`, `403`) | `0` | `1` | Fails immediately with sanitized error |
| Model Not Found / Bad Request (`404`, `400`) | `0` | `1` | Fails immediately with sanitized error |
| Quota Exhaustion (`429 RESOURCE_EXHAUSTED` / `insufficient_quota`) | `0` | `1` | Fails immediately (`*QuotaError`) |
| Malformed Output (unparseable JSON, blocked finishReason, empty content) | `0` | `1` | Fails immediately (`*MalformedResponseError`) |
| Transient (`429` rate limit without quota text, `5xx`, timeout, network/connect error) | `<= 1` (`max_retries <= 1`) | `<= 2` | Parses numeric `Retry-After` capped by `max_retry_after_seconds` (default `5.0s`), records raw & applied backoff |

- **OpenAI SDK Internal Retries Disabled:** `_get_client()` instantiates `openai.OpenAI(..., max_retries=0)` and wraps injected real `openai.OpenAI` clients having `max_retries != 0` via `.with_options(max_retries=0)`.
- **Secret Redaction:** `sanitize_provider_text(...)` masks explicit `api_key` values and patterns (`AIza...`, `sk-...`, `Bearer ...`, `x-goog-api-key`, `Authorization`, `api_key=...`, `?key=`) with `[REDACTED]` across exceptions, telemetry error fields, `__repr__`, and `__str__`.
