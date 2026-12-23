# Root Cause Analysis & Minimal Safe Diagnostic Correction Proposal

## 1. Root Cause Status

**Status:** `ROOT_CAUSE_NOT_CONFIRMED` (`AW09_WP02A4_B2_INCIDENT_ROOT_CAUSE_UNCONFIRMED`).

- **Observed Fact:** Both `live_pilot_result_r2.json` and `pilot_app.db` (`DRAFT_GENERATED`) recorded only `http_status: 400`, `sanitized_error_code: "GROQ_BAD_REQUEST"`, `sanitized_error_message: "Error code: 400"`, and `provider_request_id: null`.
- **Why Only `"Error code: 400"` Was Recorded:**
  1. `backend/detection_spec/groq_provider.py` (L1247–1248) only captures `self._sanitize(str(bad_err))` and does not inspect `bad_err.body` (dict/JSON error payload) or `response.headers` (`x-request-id` / `groq-request-id`).
  2. In `openai.OpenAI._make_status_error_from_response`, if `response.is_closed and not response.is_stream_consumed` is True (or `response.text.strip()` is empty), the OpenAI SDK sets `body = None` and formats `err_msg = f"Error code: {response.status_code}"` = `"Error code: 400"`.
- **Hypotheses (Unconfirmed Offline):**
  - *H1 (Stream/body unread or proxy/WAF/edge 400 with empty body):* HTTP 400 returned without JSON body or closed before `response.text` was read by SDK.
  - *H2 (Account/org/model-specific 400 from Groq):* e.g., model access/terms, `json_object` validation quirk, or account-level restriction on `openai/gpt-oss-20b` that returned a JSON error body which was not captured if the response stream was closed/unread.
  - *H3 (Prompt/JSON-instruction edge case):* Unlikely given `effective_user_prompt` includes `"Respond strictly with a single valid JSON object conforming to schema:"`, but unconfirmed without response body.

---

## 2. Minimal Safe Diagnostic Correction Proposal (Requires Reviewer Approval)

Before any separately authorized human-only diagnostic or live execution, apply **only** a minimal, read-safe error-observability improvement in `backend/detection_spec/groq_provider.py` (and `provider_telemetry.py` if adding optional allowlisted fields):

1. **Ensure error response body is safely readable & allowlisted on `APIStatusError` (`BadRequestError` etc.):**
   - In `_InstrumentedGroqTransport.handle_request` (`groq_provider.py` L173–186), when `response.status_code >= 400`, call `response.read()` before returning `response` (only for `status_code >= 400`, bounded/non-streaming error payloads) so `openai` SDK's `_make_status_error_from_response` always has `response.text` available instead of falling back to `"Error code: 400"`.
   - In `GroqProvider` `except openai.BadRequestError as bad_err:` (L1244–1278), extract allowlisted fields from `getattr(bad_err, "body", None)` when `isinstance(body, dict)` (specifically `error.type`, `error.code`, `error.param`, and sanitized `error.message` via `self._sanitize(..., max_length=500)`), and capture `x-request-id` / `request-id` header if `bad_err.request_id` is `None`.
2. **Strict Redaction & Safety Contract:**
   - Preserve `http_status` (`400`) and `GROQ_BAD_REQUEST` fatal abort behavior.
   - Redact credentials, `Authorization` headers, prompts, and sensitive ticket content via `sanitize_provider_text`.
   - Never dump unrestricted raw exception objects or raw response bodies.
