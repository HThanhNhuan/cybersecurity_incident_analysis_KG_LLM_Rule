# AW09-WP02A.1-R1 Provider Identity, Execution Provenance & Readiness Contract

## 1. Trustworthy Provider Identity (`resolve_provider_identity`)

Defined in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py) (`telemetry_schema_version = "1.1"`):

| Exact `(module, class_name)` / Check | `provider_mode` | `provider_vendor` | `trusted_external` | `identity_source` | `default_execution_origin` |
|---|---|---|---|---|---|
| `backend.detection_spec.gemini_provider.GeminiProvider` | `EXTERNAL_LIVE_PROVIDER` | `gemini` | `True` | `EXPLICIT_CLASS_ALLOWLIST` | Requires transport verification |
| `backend.detection_spec.openai_provider.OpenAIResponsesProvider` | `EXTERNAL_LIVE_PROVIDER` | `openai` | `True` | `EXPLICIT_CLASS_ALLOWLIST` | Requires transport verification |
| `backend.application.integration.controlled_demo_llm_provider.ControlledDemoLLMProvider` | `CONTROLLED_TEST_PROVIDER` | `controlled` | `False` | `EXPLICIT_CONTROLLED_CLASS` | `CONTROLLED_DETERMINISTIC` |
| `FakeLLMProvider`, `LiveLLMProvider`, `tests/integration/conftest.py::ControlledTestLLMProvider`, `NonCallableMock` | `CONTROLLED_TEST_PROVIDER` | `test` | `False` | `EXPLICIT_TEST_STUB` / `EXPLICIT_MOCK_OBJECT` | `FAKE_TEST_PROVIDER` |
| Any other class (including spoofs containing `Gemini` or `OpenAI` in class name) | `UNKNOWN_UNVERIFIED_PROVIDER` | `None` | `False` | `UNVERIFIED_UNKNOWN` | `UNKNOWN_UNVERIFIED` |
| `None` | `NOT_AVAILABLE` | `None` | `False` | `NONE_SUPPLIED` | `PRE_DISPATCH_CONFIG_ERROR` |

---

## 2. Execution Origin, Transport Verification & Scientific Eligibility

- **Valid `execution_origin` values:**
  1. `CONTROLLED_DETERMINISTIC` (`actual_external_dispatch_count=0`, `external_execution_verified=False`, `scientific_eligibility="CONTROLLED_ONLY"`)
  2. `FAKE_TEST_PROVIDER` (`0`, `False`, `INELIGIBLE_FAKE_TEST`)
  3. `MOCKED_EXTERNAL_TRANSPORT` (`0`, `False`, `INELIGIBLE_MOCKED_TRANSPORT` — triggered whenever `GeminiProvider` or `OpenAIResponsesProvider` receives an injected mock/`MockTransport`/non-SDK client, patched post/parse method, or mock response object)
  4. `ACTUAL_EXTERNAL_TRANSPORT` (`>= 1`, `external_execution_verified=True` iff `SUCCEEDED` & `trusted_external` & `actual_external_dispatch_count >= 1` & `external_response_count >= 1`, `ELIGIBLE_EXTERNAL_VERIFIED`)
  5. `UNKNOWN_UNVERIFIED` (`actual_external_dispatch_count=None`, `external_response_count=None`, `external_execution_verified=False`, fails closed as `INELIGIBLE_UNKNOWN_ORIGIN`)
  6. `PRE_DISPATCH_CONFIG_ERROR` (`attempt_count=0`, `actual_external_dispatch_count=0`, `external_response_count=0`, `PRE_DISPATCH_CONFIG_ERROR`)

- **Important Boundary on `ACTUAL_EXTERNAL_TRANSPORT` Verification in `R1`:**  
  No live Google or OpenAI API call was executed. The `ACTUAL_EXTERNAL_TRANSPORT` branch was verified strictly offline using a **simulated `127.0.0.1` loopback HTTP server** (`SIMULATED_LOCAL_LOOPBACK_NOT_LIVE_VENDOR`) with an unmocked `httpx.Client` / `httpx.HTTPTransport`.

---

## 3. Request Fingerprint Scope (`fingerprint_scope`)

`fingerprint_scope` is explicitly documented on every telemetry record as **`CANONICAL_EFFECTIVE_REQUEST_PARAMETERS`**:
- Captures compact sorted-key UTF-8/ASCII JSON SHA-256 over effective `(provider_vendor, requested_model, invocation_purpose, system_prompt, user_prompt, response_schema, temperature, max_output_tokens)`.
- For OpenAI `Responses`, `response_schema` reflects the effective `text_format` Pydantic model schema actually forwarded in `request_kwargs`.
- Strictly **excludes** credentials, API keys, HTTP headers, timestamps, and volatile metadata; does **not** claim raw wire-level HTTP byte serialization.

---

## 4. Frontend Readiness Separation ([researchEvidenceService.ts](file:///c:/CT502H/thesis-cti/frontend/src/services/researchEvidenceService.ts))

- `runtimeState` (`FULL_AVAILABLE`, etc.) carries `systemAvailabilityScope: 'SYSTEM_AND_COMPONENT_REACHABILITY_ONLY'`.
- `capabilitiesReadinessState` (`string | null`) and `externalExecutionVerified` (`boolean | null`) propagate verbatim without fabricating values when omitted.
- `externalLlmReadiness` resolves strictly to:
  - `'CONTROLLED_ONLY'` when `CONTROLLED_ONLY` / `AVAILABLE_CONTROLLED` / `controlled_only`
  - `'CONFIGURED_UNVERIFIED'` when `AVAILABLE` with `configured_unverified` or `external_execution_verified === false`
  - `'VERIFIED_EXTERNAL'` strictly when `AVAILABLE` with `readiness_state === 'verified_external'` AND `external_execution_verified === true`
  - `'UNAVAILABLE'` when `LIMITED` / `DISABLED` / `NOT_CONFIGURED`
  - `'UNKNOWN'` when capabilities errored or when `AVAILABLE` lacks readiness metadata.
