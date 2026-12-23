# AW09-WP02A.4-B2 — Runtime Configuration Wiring Report

## 1. End-to-End Wiring Verification (`groq_condition_aligned_pilot_v1`)

| Setting | Configured Value | Consuming Production Component(s) | Wiring Status |
|---|---|---|---|
| `provider` / `external_execution_policy` | `groq` / `external_strict` | `LLMRuntimeFactory` (`llm_runtime_factory.py`), `GroqProvider` | Consumed from env / explicit args; no cross-vendor fallback. |
| `model` | `openai/gpt-oss-20b` | `LLMRuntimeFactory`, `GroqProvider` | Consumed via `GROQ_MODEL` / `model=`. |
| `endpoint` | `https://api.groq.com/openai/v1` | `GroqProvider` | Consumed via `GROQ_BASE_URL` / `base_url=`. |
| `structured_output_mode` / `strict_json_schema` | `json_schema` / `true` | `GroqProvider` | Consumed via `GROQ_STRUCTURED_OUTPUT_MODE`, `GROQ_STRUCTURED_OUTPUT_STRICT`. |
| `schema_normalization_version` | `groq_strict_schema_v2` | `GroqProvider` | Consumed via `GROQ_STRUCTURED_OUTPUT_MODE_VERSION` / `structured_output_mode_version=`. |
| `max_completion_tokens` / `timeout_seconds` | `8192` / `45.0` | `GroqProvider` | Consumed via `GROQ_MAX_COMPLETION_TOKENS`, `GROQ_TIMEOUT_SECONDS`. |
| `prompt_version` | `condition_aligned_v1` | `DetectionPromptBuilder`, `DetectionSpecificationService`, `GroqProvider` | Default is `condition_aligned_v1`; unknown versions fail closed (`ValueError`). |
| `condition_contract_version` | `aligned_v1` | `DetectionSpecValidator` (`GenerationWorkflowService`, `RevisionOrchestrator`), `DeterministicSigmaCompiler` | `GenerationWorkflowService` instantiates `DetectionSpecValidator()` with default `aligned_v1`; `historical_unaligned` is unreachable through ordinary production generation. |
| `sampling_policy` | `provider_default_sampling` | `GroqProvider` | `temperature` / `top_p` omitted unless explicitly set. |
| `llm_repair_enabled` / `deterministic_revision_policy` | `false` / `R1_SINGLE_REVISION` | `GenerationWorkflowService`, `RevisionOrchestrator` | `enable_single_turn_llm_repair=False`, `revision_policy="R1_SINGLE_REVISION"` (at most 1 deterministic revision, 0 LLM calls). |
| `max_retries` | `0` | `GroqProvider` | **Wiring Observation**: `GroqProvider.__init__` defaults `max_retries=1` and `LLMRuntimeFactory` does not pass `max_retries` from env. The pilot runner passes `max_retries=0` explicitly to `GroqProvider(...)` and asserts `provider.max_retries == 0` before dispatch. |
