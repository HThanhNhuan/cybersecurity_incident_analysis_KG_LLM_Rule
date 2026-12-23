# AW09-WP02A.0 — Acceptance & Verification Test Matrix

**Document ID:** `AW09_WP02A0_ACCEPTANCE_TEST_MATRIX.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.0`  
**Execution Status:** **SPECIFICATION ONLY — TEST HARNESSES UNMODIFIED IN `WP02A.0`**  
**Date (UTC):** `2026-12-02`

---

## 1. Automated Test Matrix (`WP02A.1` – `WP02A.3` Gate Before Any Live Pilot)

| Workstream | Test Type & File Target | Exact Cases & Invariants Verified | Binary Acceptance Criteria |
|---|---|---|---|
| **WP02A.1** | **Unit:** `tests/unit/test_llm_runtime_factory_strict_mode.py` | External mode (`LLM_PROVIDER=gemini` or `OPENAI_LIVE_ENABLED=true`) missing key/model fails closed; NEVER falls back to `ControlledDemoLLMProvider`; `/capabilities` separates `AVAILABLE` vs `CONTROLLED_ONLY`. | `100%` fail-closed pass; `GET /api/v1/capabilities` never reports `"AVAILABLE"` when `ControlledDemoLLMProvider` is active. |
| **WP02A.1** | **Unit:** `tests/unit/test_provider_telemetry_capture.py` | Mocked `GeminiProvider` & `OpenAIResponsesProvider`: HTTP 200, HTTP 429 transient (1 retry), HTTP 429 `RESOURCE_EXHAUSTED` (`0` retry), `ReadTimeout`, missing token counts (`None`), secret redaction (`AIza*`/`sk-*`). | Exact `requested_model` vs `runtime_model`, `request_fingerprint_sha256` matches deterministic pre-call hash, zero secrets in `last_provider_metadata` or exception strings, telemetry captured on failure. |
| **WP02A.1** | **Integration:** `tests/integration/test_generation_provider_provenance.py` | In-memory isolated SQLite DB executing `GenerationWorkflowService` with mocked external provider (1 success, 1 timeout fail). | `GenerationRunResponse` & `DRAFT_GENERATED.step_metadata` expose top-level `provider_mode="EXTERNAL_LIVE_PROVIDER"` and attempt counts without altering legacy row schemas. |
| **WP02A.2** | **Unit & Negative Controls:** `tests/unit/test_kg_fusion_and_context_exposure.py` | Tests `EvidenceFusionService`, `DetectionContextAssembler`, `DetectionPromptBuilder` under: (a) populated KG discoveries, (b) NC-1 no fusion selection, (c) NC-2 isolated/empty graph, (d) NC-3 `FLAT_RETRIEVAL_NO_KG`, (e) NC-4 tight context budget truncation. | Positive `KG_ASSISTED` yields `GRAPH_DISCOVERED` evidence + `graph_context` in serialized `user_prompt`; all 4 negative controls pass cleanly (`0` fabricated triples, `0` bleed into `FLAT`, accurate truncation counters). |
| **WP02A.2** | **Integration:** `tests/integration/test_paired_context_diff.py` | Runs identical ticket sequentially under `FLAT_RETRIEVAL_NO_KG` and `KG_ASSISTED` in isolated DB; inspects `ResearchIntegrationTrace` & persisted `user_prompt_text`. | `user_prompt_text` differs meaningfully between arms on KG-connected tickets; 6-state lineage (`DISCOVERED->SELECTED->INCLUDED->SERIALIZED->CITED->VERIFIED`) reconciles `100%`. |
| **WP02A.3** | **Unit:** `tests/unit/test_observable_extractor_exe_exclusion.py` | Runs `ObservableExtractor` + `TicketQualityGate` on `schtasks.exe`, `powershell.exe`, `updater.dll`, alongside real domains `c2.evil-host.example`. | Zero `.exe`/`.dll`/`.ps1` tokens emitted as `claimed_type="domain"`; real domains still extracted & normalized cleanly. |
| **WP02A.3** | **Unit:** `tests/unit/test_grounding_contract_multi_category.py` | Tests `GroundingContractAdapter` & `DetectionSpecValidator` on `process_creation`, `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`, multi-behavior priority, plus negative non-security text (`PILOT-NEG-01`). | Supported categories populate valid `required_fields` & `required_log_sources` + `platforms`; validator accepts grounded `log_source.service` channels and rejects hallucinated services (`okta`, cross-category `powershell`); negative control leaves fields empty (`APPLICATION_INTEGRATION_BLOCKER`). |
| **WP02A.3** | **Integration:** `tests/integration/test_spec_repair_persistence.py` | Mocked LLM returns `NEEDS_REVISION` draft on attempt 1, `VERIFIED` on repair attempt; second test returns still-invalid draft on repair attempt. | Exactly `1` row inserted into `draft_revision_attempts`; valid repair proceeds to `RULE_READY`; still-invalid repair aborts cleanly at Stage 9 (`DETECTION_SPEC_NOT_VERIFIED`, `0` Sigma rules persisted). |

---

## 2. Historical & Regression Preservation Gate

Before approving `WP02A.4` live pilot execution:
1. Run existing backend regression suites (`pytest` covering APP-4.4C-SUP, APP-4.4D, stability, research trace builder) -> **zero new failures**.
2. Verify `wp02a0_before_fingerprints` across `data/app.db`, `docs/research/app44d/**`, `outputs/rule_generation/examples/**`, `app44c_sup_v3_freeze_package/**`, and `ThesisTemplate (2).docx` -> **`0` drift**.
3. Run offline `--dry-run` on `WP02A.4` pilot runner -> **`0` external HTTP requests, `PILOT-NEG-01` fails closed before LLM stage, isolated DB only**.
