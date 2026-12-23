# AW09-WP02A.4-B2 — Error Observability Implementation Report

**Stop Gate:** `AW09_WP02A4_B2_ERROR_OBSERVABILITY_READY_FOR_REVIEW`  
**Root Cause Note:** `ROOT_CAUSE_NOT_CONFIRMED` — this correction improves safe error observability and is **not** a confirmed fix for the original HTTP 400 incident.  
**Execution Scope:** OFFLINE ONLY (`0` additional external LLM calls, `0` `--execute-live` runs, `.env` untouched/unexposed).

---

## 1. OpenAI SDK Error-Response Lifecycle Findings

- Verified offline with `httpx.MockTransport` and `openai.OpenAI`: when an HTTP 400 JSON response (`{"error": {"message": ..., "type": ..., "code": ..., "param": ...}}`) is returned cleanly over `httpx`, `openai` SDK reads `response.text`, populates `APIStatusError.body` with the normalized inner error dict, and sets `APIStatusError.request_id` from `x-request-id`.
- Transport-level response-stream buffering in `_InstrumentedGroqTransport` was **not** needed and was **not** added; extraction reads only `APIStatusError.body`, `APIStatusError.response` (only when `not is_closed or is_stream_consumed`), and response headers (`x-request-id`, `request-id`, `groq-request-id`, `x-groq-request-id`).

---

## 2. Production Changes (Allowlist: `groq_provider.py`, `provider_telemetry.py`)

1. **`backend/detection_spec/provider_telemetry.py`:**
   - Added 4 backward-compatible optional fields (`default=None`) to `AttemptOutcomeRecord` and `ProviderExecutionTelemetry`: `provider_error_type`, `provider_error_code`, `provider_error_param`, `diagnostic_availability_status`.
2. **`backend/detection_spec/groq_provider.py`:**
   - Added `extract_safe_provider_error_diagnostics(exc, *, api_key=None, sensitive_texts=())` supporting both nested `{"error": {...}}` and SDK-normalized flat error dicts.
   - Explicitly classifies `diagnostic_availability_status` as `EXTRACTED`, `REDACTED_OR_OMITTED`, `MISSING`, `EMPTY`, `MALFORMED_NON_JSON`, or `OVERSIZED` (`> 16,384` bytes).
   - Added `groq-request-id` / `x-groq-request-id` fallback in `_extract_exc_headers_and_status`.
   - Wired `extract_safe_provider_error_diagnostics` into `AuthenticationError`, `PermissionDeniedError`/`NotFoundError`, and `BadRequestError` handlers without changing `GROQ_BAD_REQUEST`, `http_status`, `external_execution_verified=False`, `scientific_eligibility`, or 0-retry/0-repair fatal abort behavior.
   - Successful `200 OK` response handling is unchanged.
