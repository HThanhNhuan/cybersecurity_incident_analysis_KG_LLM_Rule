# AW09-WP02A.1-R2 Implementation Report

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *“Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Correction Gate:** `AW09-WP02A.1-R2` (Final Scientific Provenance & Test Isolation Closure)

---

## 1. Objective & Scope Compliance

`AW09-WP02A.1-R2` remediates reviewer findings **`R2-01` through `R2-05`** and reconfirms **`R1-05`** without executing external LLM requests (`actual_external_llm_calls = 0`), without schema migrations, without historical backfills, and without modifying any protected artifact (`data/app.db`, `outputs/**`, `AW09-WP01`, `wp02a0/`, `wp02a1/`, `wp02a1_r1/`, `ThesisTemplate (2).docx`, or deferred `WP02A.2`–`WP03` modules).

---

## 2. Implemented Changes (`R2-01` – `R2-05`)

1. **`R2-01` — Separation of Genuine Network Transport vs. Verified Vendor Execution:**
   - Added explicit endpoint classification (`classify_endpoint_target`, `EndpointAssessment`) and combined transport/endpoint/response assessment (`TransportOriginAssessment`) in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py) (`telemetry_schema_version = "1.2"`).
   - Both [gemini_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py) (`assess_httpx_transport_origin`) and [openai_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/openai_provider.py) (`assess_openai_transport_origin`, including inner `httpx` / `httpx2` SDK transport checks) now distinguish:
     - `CONTROLLED_DETERMINISTIC` (`CONTROLLED_ONLY`)
     - `FAKE_TEST_PROVIDER` (`INELIGIBLE_FAKE_TEST`)
     - `MOCKED_EXTERNAL_TRANSPORT` (`INELIGIBLE_MOCKED_TRANSPORT`)
     - `SIMULATED_LOCAL_ENDPOINT` (`INELIGIBLE_LOCAL_LOOPBACK`, e.g., `127.0.0.1` loopback fixture)
     - `CUSTOM_UNVERIFIED_ENDPOINT` (`INELIGIBLE_CUSTOM_ENDPOINT`, non-official remote HTTPS, private IP, `.invalid`/synthetic domains, or non-HTTPS schemes)
     - `ACTUAL_EXTERNAL_TRANSPORT` (official vendor HTTPS host `generativelanguage.googleapis.com` / `api.openai.com` + genuine unmocked transport + trusted class identity + corroborated response provenance)
     - `UNKNOWN_UNVERIFIED` / `PRE_DISPATCH_CONFIG_ERROR`
   - Separated genuine HTTP/SDK transport counters (`transport_dispatch_count`, `transport_response_count`, `transport_kind`, `endpoint_classification`, `effective_endpoint`, `vendor_execution_provenance`) from external vendor dispatch counters (`actual_external_dispatch_count`, `external_response_count`). Loopback/custom/mocked runs record `actual_external_dispatch_count = 0`, `external_response_count = 0`, and `external_execution_verified = False`.
   - Enforced a Pydantic model invariant (`ProviderExecutionTelemetry._enforce_verified_external_invariant`) so unsupported `external_execution_verified=True` always fails closed to `False`.

2. **`R2-02` — Exact Class Object Identity & Injection Consistency:**
   - Updated `resolve_provider_identity()` in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py) to compare `type(provider) is canonical_cls` via lazy module resolution without circular imports, rejecting exact module/class-name spoofing and subclasses (`identity_source = "SPOOFED_CLASS_IDENTITY_MISMATCH"`, `spoof_detected = True`, `provider_mode = "UNKNOWN_UNVERIFIED_PROVIDER"`).
   - Updated [gemini_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py), [openai_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/openai_provider.py), and [controlled_demo_llm_provider.py](file:///c:/CT502H/thesis-cti/backend/application/integration/controlled_demo_llm_provider.py) to use `resolve_provider_identity(self)` rather than hardcoding trusted identity strings (blocking subclass inheritance spoofs).
   - Unified `validate_direct_provider_injection()` and `get_llm_provider(test_provider_override=...)` through `_validate_injected_provider()` in [llm_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/llm_runtime_factory.py) (plus conflict error codes in [generation.py](file:///c:/CT502H/thesis-cti/backend/api/routes/generation.py)), enforcing spoof rejection under all policies, policy & flag conflicts under all policies, and vendor/model/live-enabled consistency under `external_strict` and active explicit vendor configurations while retaining legitimate offline `auto` test injections.

3. **`R2-03` — Preserve Missing, Null, False, True & Fail-Closed Invalid Provenance Semantics:**
   - Removed unsafe `bool()` coercion of `external_execution_verified` from [generation_dto.py](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py) and [trace_builder.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py), routing both through `normalize_external_execution_verified()` and `normalize_bool_provenance()`.
   - Added `_reject_lax_bool_coercion` `@field_validator` on `LLMDraftTrace` in [trace_models.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py) and extended [generation_workflow_service.py](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) with R2 transport/endpoint fields.
   - Updated [researchEvidenceService.ts](file:///c:/CT502H/thesis-cti/frontend/src/services/researchEvidenceService.ts) so missing/`null` remain `null` (`externalLlmReadiness = 'UNKNOWN'`) and invalid non-boolean `external_execution_verified` fails closed to `false` with `externalLlmReadiness = 'UNKNOWN'`.

4. **`R2-04` — Historical Identity Inference Boundary:**
   - Updated `_build_llm_draft_trace()` in [trace_builder.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py) and [trace_models.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py) (`provider_identity_verification`) so legacy class-name reconstruction preserves compatible `provider_mode` for historical records while explicitly labeling `provider_identity_source = "HISTORICAL_CLASS_NAME_INFERENCE"`, `provider_identity_verification = "HISTORICAL_INFERRED_UNVERIFIED"`, `provider_trusted_external = False`, and keeping `external_execution_verified` unpromoted (`None` or fail-closed `False`).

5. **`R2-05` & `R1-05` — Disposable DB/Outputs Isolation Harness & Per-Call Redaction Reconfirmation:**
   - Executed all R2 verification suites via an external scratch isolation runner binding `APP_DATABASE_URL` to a disposable scratch copy of `data/app.db`, routing temp output dirs to scratch, enforcing non-localhost socket blocking, blocking write/open/sqlite-writable operations on `data/` and `outputs/`, and asserting `0` diffs across all `389` protected files before and after every suite.
   - Reconfirmed `R1-05` invocation/run correlation, reused exception isolation, and secret redaction across DB metadata, DTOs, API responses, and `ResearchTrace`.
