# AW09-WP02A.1-R2 Scientific Provenance & Identity Contract

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Schema Version:** `ProviderExecutionTelemetry.telemetry_schema_version = "1.2"`

---

## 1. Exact Class Object Identity (`resolve_provider_identity`)

Defined in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py). Trusted identity requires **exact Python class object equality (`type(provider) is canonical_cls`)**, never subclass `isinstance()` checks or string tuple lookups alone:

- `GeminiProvider` (`backend.detection_spec.gemini_provider`): `provider_mode="EXTERNAL_LIVE_PROVIDER"`, `provider_vendor="gemini"`, `trusted_external=True`, `identity_source="EXPLICIT_TRUSTED_IMPLEMENTATION"`
- `OpenAIResponsesProvider` (`backend.detection_spec.openai_provider`): `provider_mode="EXTERNAL_LIVE_PROVIDER"`, `provider_vendor="openai"`, `trusted_external=True`, `identity_source="EXPLICIT_TRUSTED_IMPLEMENTATION"`
- `ControlledDemoLLMProvider` (`backend.application.integration.controlled_demo_llm_provider`): `provider_mode="CONTROLLED_TEST_PROVIDER"`, `provider_vendor="controlled"`, `trusted_external=False`, `identity_source="EXPLICIT_CONTROLLED_IMPLEMENTATION"`
- `FakeLLMProvider`, `LiveLLMProvider` (`backend.detection_spec.llm_provider`): `provider_mode="CONTROLLED_TEST_PROVIDER"`, `provider_vendor="test"`, `trusted_external=False`, `identity_source="EXPLICIT_TEST_STUB"`
- `tests/integration/conftest.py::ControlledTestLLMProvider`: `provider_mode="CONTROLLED_TEST_PROVIDER"`, `provider_vendor="test"`, `trusted_external=False`, `identity_source="EXPLICIT_INTEGRATION_TEST_CLASS"` (verified via module identity & source path)
- Subclasses (`class SubGemini(GeminiProvider)`) or spoofed module/class-name impersonators: `provider_mode="UNKNOWN_UNVERIFIED_PROVIDER"`, `trusted_external=False`, `spoof_detected=True`, `identity_source="SPOOFED_CLASS_IDENTITY_MISMATCH"` (rejected under **all** policies including `auto`).

---

## 2. Separation of Network Transport vs. Verified Vendor Execution

| Category | `execution_origin` | `endpoint_classification` | `transport_dispatch_count` | `actual_external_dispatch_count` | `external_execution_verified` | `scientific_eligibility` |
|---|---|---|---|---:|---:|---|
| Controlled Demo | `CONTROLLED_DETERMINISTIC` | `NOT_APPLICABLE` | `0` | `0` | `False` | `CONTROLLED_ONLY` |
| Fake / Test Stub / Mock Object | `FAKE_TEST_PROVIDER` | `NOT_APPLICABLE` | `0` | `0` | `False` | `INELIGIBLE_FAKE_TEST` |
| Mocked Client / `MockTransport` / Patched / Mock Response | `MOCKED_EXTERNAL_TRANSPORT` | Any | `0` | `0` | `False` | `INELIGIBLE_MOCKED_TRANSPORT` |
| Genuine Transport -> Local Loopback (`127.0.0.1`, `::1`, `localhost`, `0.0.0.0`) | `SIMULATED_LOCAL_ENDPOINT` | `LOCAL_LOOPBACK_ENDPOINT` | `>= 1` | `0` | `False` | `INELIGIBLE_LOCAL_LOOPBACK` |
| Genuine Transport -> Custom / Private / Synthetic / Non-HTTPS Endpoint | `CUSTOM_UNVERIFIED_ENDPOINT` | `CUSTOM_UNVERIFIED_ENDPOINT` / `SYNTHETIC_OR_INVALID_ENDPOINT` | `>= 1` | `0` | `False` | `INELIGIBLE_CUSTOM_ENDPOINT` |
| Pre-Dispatch Config / Injection Failure | `PRE_DISPATCH_CONFIG_ERROR` | `NOT_APPLICABLE` | `0` | `0` | `False` | `PRE_DISPATCH_CONFIG_ERROR` |
| Genuine Unmocked Official HTTPS Vendor Transport (`generativelanguage.googleapis.com` / `api.openai.com`) + Trusted Class + HTTP 200 Corroborated Response | `ACTUAL_EXTERNAL_TRANSPORT` | `OFFICIAL_VENDOR_ENDPOINT` | `>= 1` | `>= 1` | `True` *(iff all invariants hold)* | `ELIGIBLE_EXTERNAL_VERIFIED` *(deferred to WP02A.4)* |

---

## 3. Missing, Null & Invalid Provenance Semantics (`R2-03`)

Handled uniformly via `normalize_external_execution_verified()` and `LLMDraftTrace._reject_lax_bool_coercion`:
- Missing field -> `None` (`null` / `NOT_RECORDED`)
- Explicit `None` -> `None` (`null`)
- Explicit `False` -> `False`
- Invalid types (`"true"`, `"false"`, `"1"`, `1`, `0`, dict, list) -> fail closed `False` (frontend readiness also treats invalid `external_execution_verified` as `false` / `externalLlmReadiness = 'UNKNOWN'`)
- Explicit `True` -> `True` **only** when supported by valid official-endpoint, trusted-implementation, unmocked `ACTUAL_EXTERNAL_TRANSPORT`, `SUCCEEDED` status, and non-zero vendor dispatch/response counts; otherwise fail closed `False`.

---

## 4. Historical Inference Boundary (`R2-04`)

When `provider_telemetry` is absent (`provider_telemetry_status = "NOT_RECORDED"`):
- Historical `provider_class` -> `provider_mode` mapping preserves demonstrator compatibility without mutating `data/app.db`, **and explicitly records**:
  - `provider_identity_source = "HISTORICAL_CLASS_NAME_INFERENCE"` (or `"HISTORICAL_LEGACY_METADATA_UNVERIFIED"` if legacy `provider_mode` was present without telemetry)
  - `provider_identity_verification = "HISTORICAL_INFERRED_UNVERIFIED"` (or `"HISTORICAL_UNVERIFIED"`)
  - `provider_trusted_external = False`
  - `external_execution_verified = None` (if omitted/null) or `False` (never promoted to `True`).
