# AW09-WP02A.4-B0 — Current Provider, Readiness, and Transport Implementation Findings

**Work Package:** `AW09-WP02A.4-B0` (Investigation & Design Only — Zero External LLM Calls)
**Repository:** `C:\CT502H\thesis-cti`
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

## 1. Provider Selection & Execution Policy (`backend/application/integration/llm_runtime_factory.py`)

- **Supported Policies (`VALID_POLICIES`):** `auto`, `external_strict`, `controlled_only` (L150–159).
- **Currently Supported `LLM_PROVIDER` Values:** `gemini` (`google`), `openai`, `controlled` (L162–176). Any other value raises `LLMProviderSelectionError` (`UNSUPPORTED_LLM_PROVIDER`).
- **Precedence (`get_llm_provider`, L585–776):**
  1. `test_provider_override` (validated via `_validate_injected_provider` against exact Python class object identity and policy flags).
  2. `_validate_policy_and_flags()`: rejects conflicting combinations (`external_strict` + `controlled`, `controlled_only` + external flags, `openai_live` + `gemini_live` without `LLM_PROVIDER`, etc.).
  3. Live external provider (`GeminiProvider` or `OpenAIResponsesProvider`) when `is_live_enabled()` is `True`. Never silently falls back to `ControlledDemoLLMProvider`.
  4. `ControlledDemoLLMProvider` only when `policy == "auto"` (with no explicit external override) or `policy == "controlled_only"`, and `CONTROLLED_LLM_ENABLED == "true"`.
  5. Fail-closed `None` (default `auto` when disabled) or typed `LLMConfigurationError` under `external_strict`.
- **Gap for GroqCloud:** `groq` is not yet a recognized `LLM_PROVIDER`, nor are `GROQ_LIVE_ENABLED`, `GROQ_API_KEY`, `GROQ_MODEL`, or `GROQ_BASE_URL` parsed in `LLMRuntimeFactory`.

## 2. Current Live External Providers

### 2.1 OpenAI (`backend/detection_spec/openai_provider.py`)
- Class: `OpenAIResponsesProvider` (L157).
- API Family: Exclusively uses the OpenAI **Responses API** (`client.responses.parse(**request_kwargs)` at L536, with `SafeProviderMetadata.api_family = "responses"` at L138).
- SDK Version Observed in `.venv`: `openai == 3.31.0`, `httpx == 0.28.1`.
- **GroqCloud Compatibility Gap:** `openai.OpenAI(api_key=..., base_url="https://api.groq.com/openai/v1")` instantiates cleanly with `httpx2.HTTPTransport` (`c._client._transport`), and exposes both `client.responses` and `client.chat`. However, `OpenAIResponsesProvider` hardcodes `client.responses.parse(...)` and `provider_vendor="openai"`, whereas GroqCloud's primary OpenAI-compatible structured-output surface is `/chat/completions` (`client.chat.completions.create` / `beta.chat.completions.parse` with `response_format`), and `api.groq.com` is not in `OFFICIAL_VENDOR_HOSTS` (`provider_telemetry.py`).

### 2.2 Gemini (`backend/detection_spec/gemini_provider.py`)
- Class: `GeminiProvider` (L161).
- API Family: Direct `httpx.Client` REST calls to `https://generativelanguage.googleapis.com/v1beta` (`generateContent`) using `x-goog-api-key` header (L173, L182, L546–568).
- Preserves bounded retry (`max_retries <= 1` for transient 429/timeout/5xx; 0 retries for auth/quota/permission/malformed) and secret redaction.

## 3. Provenance, Transport & Scientific Eligibility (`backend/detection_spec/provider_telemetry.py`)

- **Exact Identity (`resolve_provider_identity`, L387):** Uses `cls is canonical_cls` against `_TRUSTED_IMPLEMENTATION_SPECS` (L319–370), currently containing `GeminiProvider`, `OpenAIResponsesProvider`, `ControlledDemoLLMProvider`, `FakeLLMProvider`, and `LiveLLMProvider`.
- **Official Vendor Hosts (`OFFICIAL_VENDOR_HOSTS`, L68–76):**
  - `gemini`: `("generativelanguage.googleapis.com",)`
  - `openai`: `("api.openai.com",)`
  - `groq` (`api.groq.com`) is NOT yet registered; without registration, `classify_endpoint_target` classifies `https://api.groq.com/openai/v1` as `CUSTOM_UNVERIFIED_ENDPOINT` -> `INELIGIBLE_CUSTOM_ENDPOINT` -> `external_execution_verified = False`.
- **Transport Inspection (`assess_openai_transport_origin`, L819 & `assess_httpx_transport_origin`, L660):**
  - Verifies genuine `httpx.HTTPTransport` / `httpx2.HTTPTransport` (rejecting `MockTransport` and `NonCallableMock`).
  - Separates `transport_dispatch_count` / `transport_response_count` from `actual_external_dispatch_count` / `external_response_count`.
  - Requires `response_obj` from `openai.*` or `httpx.Response` (HTTP 200) with provider request/response IDs and model markers.
- **Effective Transport Gap (Proxy/Mounts):** Current transport inspection checks `active_client._transport` (`HTTPTransport` / `httpx2.HTTPTransport`), **not** whether an OS/environment proxy (`HTTP_PROXY` / `HTTPS_PROXY`, observed active in this environment on `127.0.0.1:24223` requiring `NO_PROXY=127.0.0.1,localhost` for local loopback tests) or `mounts` intercepted the connection. Effective transport auditing must capture proxy/mount configuration without exposing credentials.

## 4. Readiness & Frontend Contract (`backend/api/routes/system.py`, `frontend/src/`)

- `/api/v1/capabilities` calls `LLMRuntimeFactory.probe_readiness_detail()` (zero external network calls) and emits `live_generation` with `status`, `readiness_state` (`controlled_only`, `configured_unverified`, `not_configured`, `disabled`, `configuration_conflict`), `execution_policy`, `configured_provider`, `configured_model`, and `external_execution_verified: False`.
- `frontend/src/services/researchEvidenceService.ts` (L164–192) strictly classifies `externalLlmReadiness` (`CONTROLLED_ONLY`, `CONFIGURED_UNVERIFIED`, `VERIFIED_EXTERNAL`, `UNAVAILABLE`, `UNKNOWN`) without inferring missing metadata.
- **Gap for Multi-Provider Pilot Visibility:** Neither `/capabilities` nor `CapabilitiesResponse` currently reports `secondary_provider` / fallback policy (`NO_SILENT_CROSS_VENDOR_FALLBACK`), `api_family`, or `effective_endpoint_classification`.
