# AW09-WP02A.1 Implementation Report (`CHG-01` through `CHG-04`)

**Work Package:** `AW09-WP02A.1` — Actual LLM Provider Strictness & Request-Scoped Provenance Implementation  
**Execution Mode:** Offline implementation & mocked/isolated verification ONLY (**0** external LLM network requests)  
**Outcome:** `AW09_WP02A1_READY_FOR_REVIEW`

---

## 1. Executive Summary

`AW09-WP02A.1` implemented and verified `CHG-01` through `CHG-04` across the SigmaGen LLM selection factory, capabilities API, external & controlled LLM provider adapters, workflow stage persistence, DTOs, API schemas, and research trace builder:

- **`CHG-01` — Strict Provider Selection Policy & Precedence** in [llm_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/llm_runtime_factory.py):
  - Enforces explicit `LLM_EXECUTION_POLICY` (`auto`, `external_strict`, `controlled_only`), rejects invalid policies (`LLMExecutionPolicyError`), unsupported vendors (`LLMProviderSelectionError`), and contradictory flags (`LLMConfigurationConflictError`).
  - Removes silent `gemini-2.5-flash` fallback when `GEMINI_MODEL` is unset/empty under live Gemini selection.
  - Guarantees `external_strict` and live-enabled modes NEVER fall back to `ControlledDemoLLMProvider` or accept non-external test overrides.
- **`CHG-02` — Truthful Capabilities Reporting** in [system.py (route)](file:///c:/CT502H/thesis-cti/backend/api/routes/system.py) & [system.py (schema)](file:///c:/CT502H/thesis-cti/backend/api/schemas/system.py):
  - Returns `live_generation.status == "CONTROLLED_ONLY"` with `readiness_state == "controlled_only"` when only `ControlledDemoLLMProvider` is active.
  - Distinguishes locally configured external readiness (`status == "AVAILABLE"`, `readiness_state == "configured_unverified"`, `external_execution_verified == False`) from verified live execution while making zero outbound HTTP requests during `/api/v1/capabilities`.
  - Minimal frontend badge/type/service compatibility added in [system.ts](file:///c:/CT502H/thesis-cti/frontend/src/types/system.ts), [statusMapping.ts](file:///c:/CT502H/thesis-cti/frontend/src/utils/statusMapping.ts), and [researchEvidenceService.ts](file:///c:/CT502H/thesis-cti/frontend/src/services/researchEvidenceService.ts).
- **`CHG-03` — Request-Scoped Provider Telemetry & Retry Enforcement** in [provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py), [gemini_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py), [openai_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/openai_provider.py), [controlled_demo_llm_provider.py](file:///c:/CT502H/thesis-cti/backend/application/integration/controlled_demo_llm_provider.py), and [llm_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/llm_provider.py):
  - Introduces immutable `ProviderExecutionTelemetry`, `AttemptOutcomeRecord`, and `ProviderInvocationResult` returned via `generate_with_telemetry(...)` and attached as `.telemetry` on every raised typed exception.
  - Eliminates shared mutable `last_metadata` reads from the detection/workflow pipeline; `runtime_model` is populated strictly from provider responses (`modelVersion` / `response.model`) and remains `None` when omitted.
  - Enforces bounded retry rules (`<= 1` transient retry, `0` retries on quota/auth/permission/invalid-model/bad-request/malformed-output/config-error, bounded `Retry-After` capping, SDK `max_retries=0`) and secret redaction.
- **`CHG-04` — Workflow Persistence, DTOs, API & Research Trace Provenance** in [detection_spec_service.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py), [generation_workflow_service.py](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py), [generation_dto.py](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py), [generation.py (schema)](file:///c:/CT502H/thesis-cti/backend/api/schemas/generation.py), [generation.py (route)](file:///c:/CT502H/thesis-cti/backend/api/routes/generation.py), [trace_models.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py), [trace_builder.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py), [dependencies.py](file:///c:/CT502H/thesis-cti/backend/api/dependencies.py), and [research_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/research_runtime_factory.py):
  - Persists full request-scoped provider telemetry into Stage 8 `DRAFT_GENERATED.step_metadata` for controlled runs, mocked external runs, provider runtime failures, and pre-dispatch configuration failures (`attempt_count == 0`, zero DB schema migrations).
  - Exposes read-only optional provenance on `GenerationRunDTO`, `GenerationRunResponse` (`llm_provenance_status`, `llm_provenance`), and `LLMDraftTrace`, returning `NOT_RECORDED` / `None` cleanly on legacy uninstrumented DB rows without synthetic backfill.

---

## 2. Boundary Adherence

- **Protected WP02A.2 / WP02A.3 Modules:** Zero modifications to `evidence_fusion_service.py`, `context_models.py`, `context_assembler.py`, `prompt_builder.py`, `observable_extractor.py`, `grounding_contract_adapter.py`, `detection_spec_validator.py`, `draft_revision.py`, or `models.py`.
- **Zero Live External Traffic:** All verification ran offline with `socket.socket.connect` rejecting any non-localhost TCP socket connection.
