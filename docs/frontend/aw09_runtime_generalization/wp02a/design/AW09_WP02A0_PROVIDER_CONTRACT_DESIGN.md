# AW09-WP02A.0 — Actual LLM Provider & Provenance Contract Design (`WP02A.1`)

**Document ID:** `AW09_WP02A0_PROVIDER_CONTRACT_DESIGN.md`  
**Scope:** Implementation plan only (`WP02A.1` — NO code modifications in `WP02A.0`)  
**Date (UTC):** `2026-12-02`

---

## 1. Design Objectives & Non-Regression Invariants

1. **Strict Separation of Controlled vs. External Providers:** Never silently fall back from external LLM mode to `ControlledDemoLLMProvider` (`backend/application/integration/llm_runtime_factory.py`). Preserve `ControlledDemoLLMProvider` explicitly for historical reproduction and offline regression suites.
2. **Accurate Readiness & Capabilities Reporting:** `GET /api/v1/capabilities` ([`system.py`](file:///c:/CT502H/thesis-cti/backend/api/routes/system.py)) must distinguish `"AVAILABLE"` (verified external LLM configured) from `"AVAILABLE_CONTROLLED"` (deterministic local generator only) and reflect whether external generation is enabled (`EXTERNAL_LIVE` vs `CONTROLLED_ONLY`).
3. **Attempt-Level & Runtime Model Provenance:** Separate attempted external requests (including failed timeout/429/5xx calls), successful HTTP responses, schema-valid parses, and verified specifications across [`DetectionSpecificationResult`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_models.py#L179-L192), [`GenerationStepRecord`](file:///c:/CT502H/thesis-cti/backend/persistence/models.py#L118-L143), and [`GenerationRunDTO`](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py#L138-L193) — without altering historical rows in `data/app.db`.
4. **Zero Secret Leakage:** Mask API keys and authorization headers in all error strings, `step_metadata`, `internal_debug_trace`, and API responses.

---

## 2. Configuration & Provider Selection Precedence Contract

### Target File: `backend/application/integration/llm_runtime_factory.py`

| Config Key | Allowed Values | Behavior |
|---|---|---|
| `LLM_EXECUTION_POLICY` *(new optional explicit gate, default derived safely)* | `"external_strict"`, `"controlled_only"`, `"auto"` | When `"external_strict"` (or when external flags `OPENAI_LIVE_ENABLED=true` / `GEMINI_LIVE_ENABLED=true` / `LLM_PROVIDER` in `{"openai","gemini"}`), failure to validate credentials/model fails closed with `LLM_GENERATION_DISABLED` / `LLM_PROVIDER_MISCONFIGURED` — **strictly forbidding silent fallback to `ControlledDemoLLMProvider`**. |
| `LLM_PROVIDER` | `"gemini"`, `"openai"`, `"controlled"`, `""` | Explicit selector. If set to `"gemini"` or `"openai"` while key/live flag is missing, `get_llm_provider()` raises `RuntimeError` rather than falling through to `ControlledDemoLLMProvider`. |
| `OPENAI_LIVE_ENABLED` / `OPENAI_API_KEY` / `OPENAI_MODEL` | `"true"/"false"`, secret, non-empty string | Uses `OpenAIResponsesProvider`; no silent model fallback. |
| `GEMINI_LIVE_ENABLED` / `GEMINI_API_KEY` / `GEMINI_MODEL` | `"true"/"false"`, secret, model string | Uses `GeminiProvider`; records `requested_model` explicitly rather than guessing on missing config. |
| `CONTROLLED_LLM_ENABLED` | `"true"/"false"` | Activated **only** when neither `LLM_PROVIDER` in `("openai","gemini")` nor live flags are set. |

### Target File: `backend/api/routes/system.py` & `backend/api/schemas/system.py`
- **`get_capabilities()`:** Compute `llm_status = LLMRuntimeFactory.probe_readiness()`. When `llm_status == "AVAILABLE_CONTROLLED"`, set `live_generation["status"] = "CONTROLLED_ONLY"` (or `"LIMITED"` with `mode="CONTROLLED_TEST_PROVIDER"`) rather than `"AVAILABLE"`. Reserve `live_generation["status"] = "AVAILABLE"` exclusively for active `EXTERNAL_LIVE_PROVIDER` (`llm_status == "AVAILABLE"`). Update `CapabilitiesResponse.components` docstring in `backend/api/schemas/system.py` to document `AVAILABLE_CONTROLLED`.

---

## 3. Provider Attempt, Request Fingerprint & Response Metadata Contract

### Target Files: `backend/detection_spec/gemini_provider.py`, `backend/detection_spec/openai_provider.py`, `backend/detection_spec/detection_spec_models.py`, `backend/detection_spec/detection_spec_service.py`

1. **Standardized `ProviderExecutionTelemetry` Sub-Model** (`detection_spec_models.py`):
   Add optional `provider_telemetry: Optional[Dict[str, Any]]` onto `DetectionSpecificationResult`:
   - `provider_class`: `"GeminiProvider" | "OpenAIResponsesProvider" | "ControlledDemoLLMProvider"`
   - `provider_mode`: `"EXTERNAL_LIVE_PROVIDER" | "CONTROLLED_TEST_PROVIDER"`
   - `requested_model`: Exact model string requested via env/constructor (e.g. `gemini-2.5-flash`).
   - `runtime_model`: Exact model string returned in provider JSON/SDK response (`modelVersion` / `response.model`, or `"NOT_REPORTED_BY_PROVIDER"` if absent; never copy `requested_model` silently as `runtime_model`).
   - `request_fingerprint_sha256`: SHA-256 of canonical UTF-8 serialized request envelope (`provider_class`, `requested_model`, `system_prompt`, `user_prompt`, schema mode, `temperature`) computed **before** HTTP send.
   - `provider_request_id`: Provider request/response ID (`response.id` for OpenAI, HTTP `responseId` / `x-goog-request-id` header for Gemini when returned, else `None`).
   - `attempt_count`: Integer (`1` or `2` when 1 transient retry runs).
   - `retry_reasons`: List of sanitized transient error codes (e.g. `["HTTP_429_TRANSIENT"]`, `["READ_TIMEOUT"]`).
   - `timeout_seconds`: Configured clamped float (`[5.0, 120.0]`).
   - `rate_limit_status`: `"OK" | "TRANSIENT_429_RECOVERED" | "QUOTA_EXHAUSTED" | "TIMEOUT" | "UPSTREAM_ERROR"`.
   - `usage`: `{"input_tokens": int | None, "output_tokens": int | None, "total_tokens": int | None}` (strictly `None` when not reported; never estimated).
   - `raw_http_status`: Optional integer HTTP code.
   - `safe_error_code` / `safe_error_message`: Secret-redacted summary (strip `sk-*`, `AIza*`, query `key=`, `Bearer *` tokens before persistence).

2. **Capture Telemetry Even on Failure (`detection_spec_service.py` & `generation_workflow_service.py:1148-1167`):**
   - `GeminiProvider.generate()` and `OpenAIResponsesProvider.generate()` always populate `self.last_provider_metadata` **before raising** timeout/quota/4xx/5xx exceptions, attaching it cleanly on exception handlers.
   - In `GenerationWorkflowService.execute_live_run()` Stage 8 `except Exception as exc:`, read `getattr(self.llm_provider, "last_provider_metadata", {})` and persist `provider_class`, `provider_mode`, `requested_model`, `request_fingerprint_sha256`, `attempt_count`, `retry_reasons`, `raw_http_status`, `rate_limit_status`, and redacted error message inside `GenerationStepRecord(stage_name="DRAFT_GENERATED", status="FAILED").step_metadata` (without storing any secret or fabricated response ID).

---

## 4. Top-Level Provenance Surfacing in API & Research Trace

### Target Files: `backend/application/services/generation_workflow_service.py`, `backend/application/dto/generation_dto.py`, `backend/api/schemas/generation.py`, `backend/application/research_trace/trace_builder.py`
- Populate `spec_result.provider_telemetry` inside Stage 8 `DRAFT_GENERATED = SUCCESS` `step_metadata` alongside existing `persisted_system_prompt_text` / `persisted_user_prompt_text`.
- Extend `GenerationRunDTO` and `GenerationRunResponse` with optional read-only fields derived strictly from Stage 8 metadata (`provider_class`, `provider_mode`, `requested_model`, `runtime_model`, `provider_request_id`, `token_usage`) defaulting to `None` when absent on legacy runs (zero DB schema breaking change!).
- Preserve historical runs untouched: `trace_builder.py` reads missing keys on pre-existing runs as `"NOT_RECORDED"` / `None`.

---

## 5. Required Verification Tests (`WP02A.1`)
- `tests/unit/test_llm_runtime_factory_strict_mode.py`: Prove external mode never silently falls back to `ControlledDemoLLMProvider`; test `capabilities` differentiates `"AVAILABLE"` vs `"AVAILABLE_CONTROLLED"`.
- `tests/unit/test_provider_telemetry_capture.py`: Offline mocked HTTP/SDK tests (`httpx.MockTransport` & fake OpenAI client) verifying `request_fingerprint_sha256`, `runtime_model` vs `requested_model`, token usage (`None` when omitted), transient 429 retry count `<= 1`, quota 429 `0`-retry fail-closed, secret masking, and `last_provider_metadata` persistence on raised exceptions.
- `tests/integration/test_generation_provider_provenance.py`: Execute `GenerationWorkflowService` with mocked external provider (`status=COMPLETED` and `status=FAILED`) and verify `DRAFT_GENERATED.step_metadata` + `GenerationRunResponse` provenance without touching historical DB rows.
