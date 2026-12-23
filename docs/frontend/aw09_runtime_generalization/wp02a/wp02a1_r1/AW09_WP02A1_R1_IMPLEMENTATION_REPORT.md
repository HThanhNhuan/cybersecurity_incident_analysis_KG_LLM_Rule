# AW09-WP02A.1-R1 Implementation Report

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *“Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Correction Gate:** `AW09-WP02A.1-R1` (`AW09_WP02A1_TARGETED_CORRECTION_REQUIRED` Remediation)

---

## 1. Objective & Strict Execution Boundaries

`AW09-WP02A.1-R1` closes reviewer findings **`R1-01` through `R1-06`** across provider identity classification, strict policy enforcement, transport-origin provenance, frontend readiness propagation, attempt/dispatch/fingerprint fidelity, exception telemetry isolation, end-to-end redaction, and repository-wide offline regression reconciliation.

- Zero external LLM requests executed (`actual_external_llm_calls == 0`).
- Zero database schema migrations (`backend/persistence/models.py` unchanged).
- Zero modifications to deferred `WP02A.2`–`WP03` modules, `AW09-WP01`, `WP02A.0`, original `WP02A.1` evidence (`wp02a1/`), frozen `APP-4.4D`/`APP-4.4C-SUP`/`AW08` artifacts, or `ThesisTemplate (2).docx`.
- Zero files outside the authorized `WP02A.1` source/test allowlist modified (`0` extra UI consumer files needed editing).

---

## 2. Core Corrections Implemented (`R1-01` through `R1-06`)

1. **`R1-01` — Explicit Non-Heuristic Provider Identity & Direct Injection Policy Gate:**
   - Replaced substring heuristics and unknown->external fallback in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py) (`resolve_provider_identity`) with exact `(module, class_name)` allowlist registration (`ProviderIdentity`).
   - Unknown or spoofed classes (`GeminiSpoofProvider`, `CustomOpenAIAdapter`, `CompletelyUnknownProvider`) classify strictly as `UNKNOWN_UNVERIFIED_PROVIDER` (`trusted_external=False`, `identity_source="UNVERIFIED_UNKNOWN"`, `execution_origin="UNKNOWN_UNVERIFIED"`).
   - Updated [llm_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/llm_runtime_factory.py) (`validate_direct_provider_injection` & `get_llm_provider`) and [generation_workflow_service.py](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) so direct `llm_provider` injection CANNOT bypass `LLM_EXECUTION_POLICY='external_strict'` or `'controlled_only'` or conflicting env flags.
2. **`R1-02` — Execution Origin & Transport-Verified External Provenance:**
   - Added strongly typed `execution_origin` (`CONTROLLED_DETERMINISTIC`, `FAKE_TEST_PROVIDER`, `MOCKED_EXTERNAL_TRANSPORT`, `ACTUAL_EXTERNAL_TRANSPORT`, `UNKNOWN_UNVERIFIED`, `PRE_DISPATCH_CONFIG_ERROR`) and fail-closed `scientific_eligibility` (`compute_scientific_eligibility`).
   - Implemented `assess_httpx_transport_origin` in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py) and `assess_openai_transport_origin` so injected `MagicMock`, `httpx.MockTransport`, custom clients, or mock responses deterministically record `execution_origin="MOCKED_EXTERNAL_TRANSPORT"`, `external_execution_verified=False`, and `actual_external_dispatch_count=0`.
   - Updated [gemini_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py), [openai_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/openai_provider.py), [controlled_demo_llm_provider.py](file:///c:/CT502H/thesis-cti/backend/application/integration/controlled_demo_llm_provider.py), [generation_dto.py](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py), [trace_models.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py), and [trace_builder.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py) (also removing substring `"EXTERNAL_LIVE_PROVIDER"` inference in `trace_builder.py`).
3. **`R1-03` — Truthful Frontend Readiness Semantics:**
   - Extended [system.ts](file:///c:/CT502H/thesis-cti/frontend/src/types/system.ts) (`CapabilityDetail`) and [researchEvidenceService.ts](file:///c:/CT502H/thesis-cti/frontend/src/services/researchEvidenceService.ts) to propagate `readiness_state` and `external_execution_verified` verbatim (`null` if missing), scope `FULL_AVAILABLE` explicitly (`systemAvailabilityScope: 'SYSTEM_AND_COMPONENT_REACHABILITY_ONLY'`), and expose independent `externalLlmReadiness` (`VERIFIED_EXTERNAL | CONFIGURED_UNVERIFIED | CONTROLLED_ONLY | UNAVAILABLE | UNKNOWN`). Missing metadata remains `'UNKNOWN'`.
4. **`R1-04` — Attempt/Dispatch Accounting & Effective Request Fingerprints:**
   - Separated `attempt_count` (provider-operation attempts) from `actual_external_dispatch_count` and `external_response_count` (`0` for controlled/fake/mocked/config failures; `None` if unknown), recorded `fingerprint_scope="CANONICAL_EFFECTIVE_REQUEST_PARAMETERS"`, resolved OpenAI effective `text_format` prior to fingerprinting, and verified independent hash reconstruction in [test_wp02a1_r1_corrections.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a1_r1_corrections.py).
5. **`R1-05` — Reused Exception Isolation & End-to-End Redaction:**
   - Updated [llm_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/llm_provider.py), [detection_spec_service.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py), and [generation_workflow_service.py](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) so `expected_invocation_id` is passed per call and any stale `.telemetry` on a reused exception instance whose `(invocation_id, generation_run_id)` does not match is ignored/replaced cleanly, with secrets redacted across exceptions, step metadata, `internal_debug_trace`, DTOs, API responses, and research traces.
6. **`R1-06` — Full Offline Regression & Historical Integrity Reconciliation:**
   - Executed socket-blocked regressions across `unit`/`api`/`app`, `integration`, and root `test_*.py`, restored transient test mutations to `outputs/` and `data/app.db` (`a2d15ee0...`), confirmed `0` unexpected drift in [wp02a1_r1_diff_audit.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_diff_audit.json), and reconciled legacy `10555ae7...` vs baseline `a2d15ee0...` DB hashes.
