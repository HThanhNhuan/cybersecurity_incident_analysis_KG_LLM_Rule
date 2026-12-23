# AW09-WP02A.4-B0 — Provenance, Request/Response Correlation & Effective Transport Plan

**Work Package:** `AW09-WP02A.4-B0` (Design Only)

## 1. Requested vs. Actual Runtime Identity & Model Accounting

- **Requested vs. Actual Model:**
  - `requested_model`: exact configured `GROQ_MODEL` / `GEMINI_MODEL` / `OPENAI_MODEL` string before dispatch.
  - `runtime_model`: exact `response.model` (Groq/OpenAI) or `modelVersion` (Gemini) returned by the vendor response.
  - Never overwrite `requested_model` with `runtime_model` or vice versa; persist both in `ProviderExecutionTelemetry` and `GenerationStepRecord.step_metadata`.
- **Per-Invocation Correlation:**
  - Every provider dispatch (primary `SPEC_DRAFT` and optional single-turn `SPEC_REPAIR`) generates a distinct UUID4 `invocation_id`, `request_fingerprint_sha256` (over `provider_vendor`, `requested_model`, `invocation_purpose`, `system_prompt`, `user_prompt`, `response_schema`, `temperature`, `max_output_tokens` — excluding secrets), and captures vendor `provider_request_id` (`x-request-id` / `response.id`).
  - `primary_invocation_id` is never overwritten when `repair_invocation_id` runs (`RES-05` invariant).

## 2. Effective Transport & Proxy Audit Plan

During B0 isolation testing, an active environment proxy (`HTTP_PROXY=http://127.0.0.1:24223`) was observed on the host, requiring `NO_PROXY=127.0.0.1,localhost` for loopback traffic. Without explicit effective-transport inspection, a provider could appear to use `httpx.HTTPTransport` / `httpx2.HTTPTransport` while traffic is routed through a proxy or custom mount.

**WP02A.4-B1 Effective Transport Audit Fields (Additive to `ProviderExecutionTelemetry` / `TransportOriginAssessment`):**
1. **`effective_transport_mode`:** `DIRECT_VENDOR_TLS` | `PROXY_ROUTED` | `CUSTOM_MOUNT` | `MOCKED_TRANSPORT` | `NONE_PRE_DISPATCH`.
2. **`proxy_detected` (`bool`):** Inspect `active_client._mounts` (or `httpx2` mounts) and `trust_env` + `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables (never log proxy credentials; strip userinfo via `sanitize_endpoint_url`).
3. **`effective_endpoint` & `endpoint_classification`:**
   - `https://api.groq.com/openai/v1` -> `OFFICIAL_VENDOR_ENDPOINT` (only when `provider_vendor == "groq"` and `GroqProvider` exact class identity holds).
   - `https://generativelanguage.googleapis.com/v1beta` -> `OFFICIAL_VENDOR_ENDPOINT` (for `gemini`).
   - `https://api.openai.com/v1` -> `OFFICIAL_VENDOR_ENDPOINT` (for `openai`).
   - Loopback / private IP / `.localhost` / `.example` / non-HTTPS -> `LOCAL_LOOPBACK_ENDPOINT` or `SYNTHETIC_OR_INVALID_ENDPOINT` -> `external_execution_verified = False`, `scientific_eligibility = INELIGIBLE_*`.
4. **Groq Response Corroboration (`_check_groq_response_provenance`):**
   - Require genuine `openai.types.chat.ChatCompletion` (module `openai.types.chat.*`, never `dict` or `NonCallableMock`), non-empty `response.id` (e.g. `chatcmpl-...`) or `x-request-id` header, and non-empty `response.model`.
   - Only when ALL of `(trusted_external=True, execution_origin="ACTUAL_EXTERNAL_TRANSPORT", endpoint_classification="OFFICIAL_VENDOR_ENDPOINT", execution_status="SUCCEEDED", actual_external_dispatch_count>=1, external_response_count>=1, response_corroborated=True)` hold may `external_execution_verified` become `True` and `scientific_eligibility` become `"ELIGIBLE_EXTERNAL_VERIFIED"`.

## 3. Secret Protection Invariants

- `.env` is never read into logs, artifacts, or responses.
- `GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY` are redacted by `_SECRET_PATTERNS` (`gsk_...` pattern to be added to `_SECRET_PATTERNS` in `provider_telemetry.py` alongside `AIza...` and `sk-...`) and explicit secret string replacement in `sanitize_provider_text`.
