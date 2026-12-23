# AW09-WP02A.4-B1 — GroqCloud Implementation Report

**Provider Class:** `GroqProvider` (`backend/detection_spec/groq_provider.py`)
**Endpoint:** `https://api.groq.com/openai/v1` (Chat Completions API via `openai.OpenAI` v3.31.0)
**External Dispatches Executed in B1:** `0` (Offline verification only)

## 1. Configuration & Policy Integration

- **Environment Variables:** `LLM_PROVIDER=groq`, `GROQ_LIVE_ENABLED`, `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_BASE_URL` (optional, defaults to `https://api.groq.com/openai/v1`), `GROQ_STRUCTURED_OUTPUT_MODE` (`json_schema` | `json_object`), `GROQ_STRUCTURED_OUTPUT_STRICT` (`true` | `false`), `LLM_EXECUTION_POLICY` (`auto` | `external_strict` | `controlled_only`).
- **Fail-Closed Selection (`LLMRuntimeFactory`):**
  - Explicit `GROQ_MODEL` pinning required (no implicit default model).
  - Missing/conflicting flags raise typed `LLMConfigurationError` / `LLMConfigurationConflictError` / `GroqModelMissingError` / `GroqLiveDisabledError`.
  - **Zero silent fallback** to Gemini, OpenAI, or `ControlledDemoLLMProvider`.
  - Gemini (`GeminiProvider`) and OpenAI (`OpenAIResponsesProvider`) compatibility fully preserved.

## 2. Typed Error Taxonomy & Retry Policy

- SDK automatic retries are explicitly disabled (`max_retries=0` on `openai.OpenAI`).
- **0 retries (fail closed):** `GroqLiveDisabledError`, `GroqKeyMissingError`, `GroqModelMissingError`, `GroqConfigurationError`, `GroqAuthenticationError` (401), `GroqPermissionDeniedError` (403/404), `GroqQuotaError` (quota/billing 429), `GroqMalformedResponseError` (400 / invalid JSON / local Pydantic schema validation failure), `GroqBudgetExceededError`.
- **At most 1 retry (bounded):** `GroqRateLimitError` (transient 429 with bounded `Retry-After <= 5.0s`), `GroqTimeoutError`, `GroqServerError` (5xx / connection errors).
- **Secret Protection:** `gsk_...` pattern added to `_SECRET_PATTERNS` in `provider_telemetry.py`; `GroqProvider.__repr__` and `_sanitize()` redact API keys and auth headers across errors and persisted telemetry.
