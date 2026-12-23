# AW09-WP02A.1 Provider Policy Precedence Matrix & `/capabilities` Contract

## 1. Execution Policy & Selection Precedence (`LLMRuntimeFactory`)

Source: [llm_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/llm_runtime_factory.py)

| Step | Environment / Arguments | Outcome | Error Code / Status |
|---|---|---|---|
| 1 | `test_provider_override != None` and `LLM_EXECUTION_POLICY != external_strict` | Returns argument-scoped `test_provider_override` (never persisted globally) | Caller test stub |
| 1b | `test_provider_override != None` (non-external) and `LLM_EXECUTION_POLICY=external_strict` | Raises `LLMConfigurationConflictError` with `attempt_count=0` telemetry | `EXTERNAL_STRICT_REJECTS_CONTROLLED_OVERRIDE` |
| 2 | Invalid `LLM_EXECUTION_POLICY` (not in `auto`, `external_strict`, `controlled_only`) | Raises `LLMExecutionPolicyError` / `probe_readiness() == NOT_CONFIGURED` | `INVALID_EXECUTION_POLICY` |
| 2b | Unrecognized `LLM_PROVIDER` (not in `gemini`, `google`, `openai`, `controlled`) | Raises `LLMProviderSelectionError` / `probe_readiness() == NOT_CONFIGURED` | `UNSUPPORTED_LLM_PROVIDER` |
| 3 | Conflicting flags (`external_strict` + controlled flags, `controlled_only` + live flags, mismatched vendor + live flag, dual `OPENAI_LIVE_ENABLED=true` & `GEMINI_LIVE_ENABLED=true` without `LLM_PROVIDER`) | Raises `LLMConfigurationConflictError` / `probe_readiness() == NOT_CONFIGURED` | `CONFLICTING_LLM_POLICY_FLAGS` / `CONFLICTING_LLM_PROVIDER_FLAGS` / `AMBIGUOUS_DUAL_LIVE_PROVIDERS` |
| 4 | `LLM_EXECUTION_POLICY=controlled_only` or `LLM_PROVIDER=controlled` with `CONTROLLED_LLM_ENABLED=true` | Returns `ControlledDemoLLMProvider` | `AVAILABLE_CONTROLLED` |
| 4b | `LLM_EXECUTION_POLICY=controlled_only` or `LLM_PROVIDER=controlled` with `CONTROLLED_LLM_ENABLED != true` | Raises `LLMConfigurationError` (`probe_readiness() == DISABLED`) | `CONTROLLED_LLM_DISABLED` |
| 5 | Selected external vendor (`gemini` or `openai`) live-enabled + non-empty key + non-empty model | Returns `GeminiProvider` or `OpenAIResponsesProvider` (checked via `_check_safety_switch()`) | `AVAILABLE` (`configured_unverified`) |
| 5b | Selected external vendor live-enabled + missing API key or missing/empty model (including `GEMINI_MODEL=""` or unset) | Raises `GeminiKeyMissingError` / `GeminiModelMissingError` / `OpenAIKeyMissingError` / `OpenAIModelMissingError` — **NEVER** falls back to controlled demo | `NOT_CONFIGURED` (`*_KEY_MISSING` / `*_MODEL_MISSING`) |
| 6 | `LLM_EXECUTION_POLICY=external_strict` with selected vendor disabled | Raises `GeminiLiveDisabledError` / `OpenAILiveDisabledError` — **NEVER** falls back | `NOT_CONFIGURED` (`*_LIVE_DISABLED`) |
| 7 | `LLM_EXECUTION_POLICY=auto`, live disabled, `LLM_PROVIDER` unset, `CONTROLLED_LLM_ENABLED=true` | Returns `ControlledDemoLLMProvider` | `AVAILABLE_CONTROLLED` |
| 8 | `LLM_EXECUTION_POLICY=auto`, both live external & controlled disabled | Returns `None` (fail closed at Stage 8) | `DISABLED` (`LLM_GENERATION_DISABLED`) |

---

## 2. `/api/v1/capabilities` Truthful Contract (`CHG-02`)

Sources: [system.py (route)](file:///c:/CT502H/thesis-cti/backend/api/routes/system.py), [system.py (schema)](file:///c:/CT502H/thesis-cti/backend/api/schemas/system.py)

| Condition (`retrieval`, `kg`, `grounding` all `AVAILABLE`) | `live_generation.status` | `live_generation.readiness_state` | `external_execution_verified` | `components.llm_drafting` |
|---|---|---|---|---|
| `ControlledDemoLLMProvider` active | `CONTROLLED_ONLY` | `controlled_only` | `False` | `AVAILABLE_CONTROLLED` |
| Gemini or OpenAI locally configured | `AVAILABLE` | `configured_unverified` | `False` | `AVAILABLE` |
| Live disabled under `auto`, controlled disabled | `LIMITED` | `disabled` | `False` | `DISABLED` |
| Missing key/model, conflict, invalid policy | `LIMITED` | `not_configured` / `configuration_conflict` | `False` | `NOT_CONFIGURED` |

`/api/v1/capabilities` performs **0** external HTTP/SDK calls.

---

## 3. Observed Ambient `.env` Interaction Note

During regression execution, the workspace `.env` (loaded via `python-dotenv` with `override=False`) contained `LLM_PROVIDER=gemini` alongside `GEMINI_API_KEY` and `GEMINI_MODEL`. Legacy pre-Gemini tests (`test_llm_runtime_factory.py`, `test_system_capabilities_readiness.py`, `test_live_research_fail_closed.py`, `test_live_case_02_smoke.py`) only patched `OPENAI_LIVE_ENABLED="false"` without clearing `LLM_PROVIDER`. With `LLM_PROVIDER=openai` & `GEMINI_LIVE_ENABLED=false` explicitly isolated from ambient `.env`, all `12/12` factory/capabilities tests and `5/5` fail-closed/smoke tests pass unchanged. New `WP02A.1` tests isolate `os.environ` via `clear=True` and enforce a global non-localhost socket blocker.
