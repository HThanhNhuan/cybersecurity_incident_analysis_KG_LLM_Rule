# AW09-WP02A.1 Workflow Persistence, DTO & API Provenance Report (`CHG-04`)

## 1. Stage 8 (`DRAFT_GENERATED`) Persistence Without Schema Migrations

Sources: [detection_spec_service.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py), [generation_workflow_service.py](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py)

- `DetectionSpecificationService.generate_specification(...)` accepts explicit keyword parameters `generation_run_id` and `invocation_purpose` (prevented from leaking into `DetectionContextAssembler` `**kwargs`), delegates to `invoke_provider_with_telemetry(...)`, and attaches `provider_telemetry` (`ProviderExecutionTelemetry`) onto `DetectionSpecificationResult` (and `repair_provider_telemetry` on repair).
- `GenerationWorkflowService` persists telemetry directly inside `GenerationStepRecord.step_metadata` for stage `DRAFT_GENERATED` (`step_order=8`) across ALL execution paths (zero SQLite DDL changes):
  1. **Controlled Success (`ControlledDemoLLMProvider`):** `provider_mode="CONTROLLED_TEST_PROVIDER"`, `external_execution_verified=False`, `attempt_count=1`, `invocation_id`, `request_fingerprint_sha256`, `generation_run_id=run_id`.
  2. **Mocked/External Live Success (`GeminiProvider` / `OpenAIResponsesProvider`):** `provider_mode="EXTERNAL_LIVE_PROVIDER"`, `external_execution_verified=True`, `requested_model`, `runtime_model`, `provider_request_id`, token usage, `attempt_outcomes`, `http_status=200`.
  3. **Provider Runtime Failure (timeout, quota, auth, malformed response):** Persists `FAILED` `DRAFT_GENERATED` step containing the failure exception's `.telemetry` (`execution_status="FAILED"`, `runtime_model=None`, `sanitized_error_code`, sanitized message) correlated to `run_id`—completely isolated from any earlier call on the same provider instance.
  4. **Pre-Dispatch Config Failure / Disabled Mode:** When `LLMRuntimeFactory.get_llm_provider()` raises a config/policy error or returns `None`, `GenerationWorkflowService` persists `FAILED` `DRAFT_GENERATED` telemetry with `attempt_count=0` and `execution_status="NOT_DISPATCHED_CONFIG_ERROR"`.
- In addition, [research_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/research_runtime_factory.py), [dependencies.py](file:///c:/CT502H/thesis-cti/backend/api/dependencies.py), and [generation.py (route)](file:///c:/CT502H/thesis-cti/backend/api/routes/generation.py) defer LLM configuration errors from FastAPI DI resolution into Stage 8 so HTTP `POST /api/v1/tickets/{ticket_id}/generation-runs` persists the failed run and returns structured `409 Conflict` with `generation_run_id` instead of crashing before DB logging.

---

## 2. Read-Only DTO, API Schema & Research Trace Mapping

Sources: [generation_dto.py](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py), [generation.py (schema)](file:///c:/CT502H/thesis-cti/backend/api/schemas/generation.py), [trace_models.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py), [trace_builder.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py)

- `GenerationRunDTO` and `GenerationRunResponse` expose:
  - `llm_provenance_status`: `"RECORDED"` when `DRAFT_GENERATED.step_metadata["provider_telemetry"]["invocation_id"]` is present; `"NOT_RECORDED"` otherwise.
  - `llm_provenance`: read-only summary dictionary (or `None` on legacy runs lacking WP02A.1 request-scoped telemetry).
- `LLMDraftTrace` exposes matching fields (`provider_telemetry_status`, `invocation_id`, `requested_model`, `runtime_model`, `execution_status`, `external_execution_verified`, `request_fingerprint_sha256`, `provider_request_id`, `attempt_count`, `http_status`, `prompt_tokens`, `completion_tokens`, `total_tokens`, `sanitized_error_code`, `sanitized_error_message`, `provider_telemetry`).
- **Legacy DB Compatibility Verified:** Existing historical rows without `provider_telemetry` undergo **zero** synthetic backfill and report `llm_provenance_status == "NOT_RECORDED"`, `llm_provenance == None`, `runtime_model == None`, `invocation_id == None`, `attempt_count == None`.
