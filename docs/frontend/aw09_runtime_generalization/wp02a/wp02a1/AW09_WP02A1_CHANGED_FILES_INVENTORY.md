# AW09-WP02A.1 Changed Files Inventory

Exact SHA-256 inventory derived directly from [wp02a1_diff_audit.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1/wp02a1_diff_audit.json).

---

## 1. Authorized Modified Files (`20`)

| File | Before SHA-256 (prefix) | After SHA-256 (prefix) | Before Size | After Size |
|---|---|---|---|---|
| [backend/api/dependencies.py](file:///c:/CT502H/thesis-cti/backend/api/dependencies.py) | `a0f95a73` | `dd3c2f06` | `4709` | `4730` |
| [backend/api/routes/generation.py](file:///c:/CT502H/thesis-cti/backend/api/routes/generation.py) | `fd4f3195` | `687c6c04` | `13915` | `14378` |
| [backend/api/routes/system.py](file:///c:/CT502H/thesis-cti/backend/api/routes/system.py) | `ce92d1bf` | `d7f31cc4` | `4927` | `5849` |
| [backend/api/schemas/generation.py](file:///c:/CT502H/thesis-cti/backend/api/schemas/generation.py) | `b8f7551c` | `80acbb4b` | `6049` | `6419` |
| [backend/api/schemas/system.py](file:///c:/CT502H/thesis-cti/backend/api/schemas/system.py) | `de233f9b` | `1142ddf5` | `1887` | `1975` |
| [backend/application/dto/generation_dto.py](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py) | `bf9180a8` | `0678468a` | `6933` | `9798` |
| [backend/application/integration/controlled_demo_llm_provider.py](file:///c:/CT502H/thesis-cti/backend/application/integration/controlled_demo_llm_provider.py) | `54949c4f` | `338545cc` | `10036` | `14139` |
| [backend/application/integration/llm_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/llm_runtime_factory.py) | `0c485912` | `da43c9b2` | `6536` | `25406` |
| [backend/application/integration/research_runtime_factory.py](file:///c:/CT502H/thesis-cti/backend/application/integration/research_runtime_factory.py) | `7e5896cf` | `748b91aa` | `6829` | `7404` |
| [backend/application/research_trace/trace_builder.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py) | `060796e0` | `2ee34e4e` | `25510` | `27683` |
| [backend/application/research_trace/trace_models.py](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py) | `ff551216` | `72c77798` | `13247` | `14212` |
| [backend/application/services/generation_workflow_service.py](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) | `f64c136f` | `d9ccd52d` | `90754` | `99089` |
| [backend/detection_spec/detection_spec_models.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_models.py) | `50fd49e5` | `732bbfd8` | `11143` | `11506` |
| [backend/detection_spec/detection_spec_service.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py) | `6af19ff1` | `46f593cb` | `13250` | `14122` |
| [backend/detection_spec/gemini_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py) | `27cc6c48` | `446d705b` | `18380` | `42782` |
| [backend/detection_spec/llm_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/llm_provider.py) | `7832609a` | `2f7f66e8` | `4187` | `9661` |
| [backend/detection_spec/openai_provider.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/openai_provider.py) | `70e578a7` | `d52f7990` | `17214` | `41051` |
| [frontend/src/services/researchEvidenceService.ts](file:///c:/CT502H/thesis-cti/frontend/src/services/researchEvidenceService.ts) | `eb25d6cc` | `ffd5252d` | `6469` | `6530` |
| [frontend/src/types/system.ts](file:///c:/CT502H/thesis-cti/frontend/src/types/system.ts) | `e2db6fb4` | `9a948c64` | `931` | `953` |
| [frontend/src/utils/statusMapping.ts](file:///c:/CT502H/thesis-cti/frontend/src/utils/statusMapping.ts) | `537e6746` | `0dd5ab54` | `4260` | `4348` |

---

## 2. Authorized New Files (`4` Source/Test Files + `wp02a1/` Deliverables)

| File | SHA-256 (prefix) | Size | Purpose |
|---|---|---|---|
| [backend/detection_spec/provider_telemetry.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/provider_telemetry.py) | `59372ccd` | `8911` | `ProviderExecutionTelemetry`, `AttemptOutcomeRecord`, fingerprinting, redaction, Retry-After parsing |
| [tests/unit/test_wp02a1_provider_selection_and_capabilities.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a1_provider_selection_and_capabilities.py) | `116bbd79` | `9900` | `CHG-01` & `CHG-02` unit suite |
| [tests/unit/test_wp02a1_provider_telemetry.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a1_provider_telemetry.py) | `628b09c0` | `15991` | `CHG-03` telemetry, retry, thread-safety & negative-control suite |
| [tests/integration/test_wp02a1_workflow_and_api_provenance.py](file:///c:/CT502H/thesis-cti/tests/integration/test_wp02a1_workflow_and_api_provenance.py) | `52b712a3` | `18973` | `CHG-02` & `CHG-04` offline SQLite/FastAPI integration suite |
