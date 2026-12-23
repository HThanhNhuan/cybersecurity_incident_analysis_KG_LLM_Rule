# Diagnostic Security & Privacy Contract

1. **Untrusted Input Treatment:** All provider error bodies, headers, and fields are treated as untrusted input.
2. **Strict Token Validation:**
   - `provider_error_type` & `provider_error_code`: `^[A-Za-z0-9_.\-]{1,64}$`
   - `provider_error_param`: `^[A-Za-z0-9_.\-\[\]]{1,64}$`
   - `provider_request_id`: `^[A-Za-z0-9_.\-]{1,128}$`
   - Any token failing regex or matching unsafe patterns is discarded (`None`).
3. **Bounded Size & Non-JSON Safety:** Bodies exceeding `16,384` bytes are classified `OVERSIZED` and never serialized; non-JSON/HTML bodies are classified `MALFORMED_NON_JSON` without echoing body text.
4. **Secret, Header, Prompt & Narrative Redaction:**
   - Rejects and omits any free-text message containing API keys (`gsk_`, `AIza`, `sk-`, or active `self._api_key`), `Authorization:` / `Bearer` headers, HTML/XML tags, control characters, `<untrusted_context>`, or 24-character substrings of `system_prompt` / `effective_user_prompt` (including ticket narratives).
   - When omitted, `diagnostic_availability_status` is set to `"REDACTED_OR_OMITTED"` and `safe_message` records only a generic omission notice (`Error code: <status> (diagnostic message omitted due to redaction policy)`).
5. **Unchanged Fatal & Provenance Semantics:** HTTP 400 remains `GROQ_BAD_REQUEST`, `external_execution_verified=False`, `scientific_cohort_eligible=False`, `0` retries, `0` repairs, `0` fallbacks.
