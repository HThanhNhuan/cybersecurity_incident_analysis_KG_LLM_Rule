# AW09-WP02A.4-B0 — GroqCloud Primary & Multi-Vendor Integration Design

**Work Package:** `AW09-WP02A.4-B0` (Design Only — Zero Production GroqCloud Code Added)
**Authorization Boundary:** No external LLM calls; no production provider edits in B0.

## 1. Design Goals

1. Support **GroqCloud** (`groq`) as the primary external LLM provider for the future bounded pilot (`<= 10` dispatches), while preserving **Gemini** (`gemini`, secondary) and **OpenAI** (`openai`) compatibility.
2. Maintain **strict fail-closed policy enforcement**: zero silent fallback from GroqCloud to Gemini, OpenAI, or `ControlledDemoLLMProvider`. Any vendor switch must be explicit (new request/run or explicit configuration) and recorded in provenance.
3. Enforce **unaugmented generation**: no tool calling, no web search, no code interpreter, no external retrieval inside provider calls.
4. Preserve **single-turn bounded repair** (`enable_single_turn_llm_repair`, max 1 repair attempt) with independent primary vs. repair invocation attribution.

## 2. Proposed `GroqProvider` Architecture (`backend/detection_spec/groq_provider.py`)

- **Protocol & Identity:** Implement `GroqProvider` adhering to `LLMProvider` (`generate(...)` and `generate_with_telemetry(...)`), registered in `_TRUSTED_IMPLEMENTATION_SPECS` as:
  `("backend.detection_spec.groq_provider", "GroqProvider") -> ("EXTERNAL_LIVE_PROVIDER", "groq", True, "EXPLICIT_TRUSTED_IMPLEMENTATION", "UNKNOWN_UNVERIFIED")`.
- **Official Endpoint & Host Allowlist:**
  - `OFFICIAL_VENDOR_HOSTS["groq"] = ("api.groq.com",)`
  - `DEFAULT_VENDOR_BASE_URLS["groq"] = "https://api.groq.com/openai/v1"`
- **Transport & API Surface:**
  - Use `openai.OpenAI(api_key=..., base_url=resolved_base_url, timeout=self.timeout, max_retries=0)` (with SDK internal retries disabled so `GroqProvider` enforces bounded `max_retries <= 1` with `AttemptOutcomeRecord` telemetry).
  - Primary structured-output call: `client.chat.completions.create(...)` with `response_format={"type": "json_schema", "json_schema": {"name": "llm_detection_specification_draft", "strict": True, "schema": json_schema}}` (with deterministic fallback to `{"type": "json_object"}` + schema-in-instructions ONLY if a specific Groq model does not support `json_schema` strict mode, recorded in `structured_output_mode` — never fabricated).
  - Parse JSON strictly into `LLMDetectionSpecificationDraft.model_validate(...)`; malformed JSON or schema failure raises `GroqMalformedResponseError` with **0 retries**.
- **Environment & Safety Switches (Fail-Closed):**
  - `GROQ_LIVE_ENABLED` must be explicitly `"true"` (unless `LLM_PROVIDER=groq` policy rules require explicit flag — require `GROQ_LIVE_ENABLED=true` consistently with `OPENAI_LIVE_ENABLED`!).
  - `GROQ_API_KEY` must be non-empty (never logged, serialized, or included in error messages/fingerprints; masked in `__repr__` and `sanitize_provider_text`).
  - `GROQ_MODEL` must be explicitly configured (no silent default model substitution).
  - `GROQ_BASE_URL` optional override (defaults to `https://api.groq.com/openai/v1`); non-official hosts automatically downgrade `endpoint_classification` and `scientific_eligibility` (`INELIGIBLE_LOCAL_LOOPBACK` / `INELIGIBLE_CUSTOM_ENDPOINT`).
- **Error Hierarchy & Bounded Retry:**
  - Mirror `OpenAIResponsesProvider` / `GeminiProvider`: `GroqProviderError`, `GroqLiveDisabledError`, `GroqKeyMissingError`, `GroqModelMissingError`, `GroqAuthenticationError` (401, 0 retries), `GroqPermissionDeniedError` (403/404, 0 retries), `GroqQuotaError` (429 quota/billing, 0 retries), `GroqRateLimitError` (429 transient, max 1 retry honoring bounded `Retry-After <= 5s`), `GroqTimeoutError` (max 1 retry), `GroqMalformedResponseError` (0 retries), `GroqServerError` (5xx/connection, max 1 retry).

## 3. `LLMRuntimeFactory` & Readiness Extensions

- Extend `get_explicit_provider_env()` to recognize `"groq"`.
- Extend `_validate_policy_and_flags()` to check `GROQ_LIVE_ENABLED` and reject ambiguous multi-vendor `*_LIVE_ENABLED=true` flags when `LLM_PROVIDER` is unset (`AMBIGUOUS_MULTIPLE_LIVE_PROVIDERS`).
- **Explicit No-Silent-Fallback Contract:** Under `LLM_EXECUTION_POLICY=external_strict` and `LLM_PROVIDER=groq`, if GroqCloud fails (auth/quota/rate-limit/timeout/5xx), the run MUST fail closed with typed `GroqProviderError` telemetry. Switching to Gemini (secondary) requires an explicit operator/pilot configuration change (`LLM_PROVIDER=gemini`, `GEMINI_LIVE_ENABLED=true`), recorded as a distinct run/invocation.
- Extend `probe_readiness_detail()` and `/api/v1/capabilities` to expose `selected_provider="groq"`, `configured_model`, `readiness_state="configured_unverified"` (zero external network calls during readiness probing), and `api_family="chat.completions"`.
