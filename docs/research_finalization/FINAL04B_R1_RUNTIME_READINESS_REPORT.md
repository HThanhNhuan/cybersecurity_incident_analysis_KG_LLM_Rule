# SIGMAGEN — FINAL-04B-R1: Application Runtime Readiness & Single-Ticket End-to-End Integration Report

**Readiness Decision:** `FINAL04B_R1_READY_FOR_SINGLE_OLLAMA_RUN`  
**Authoritative Research Decision:** `RETAIN_E2_WITH_EXPLICIT_LIMITS`  
**Retained Methodology:** `task03j_e2_brgdg_v1` (E2 M3)  
**Additional Real LLM Inference Executed:** `0` (`OLLAMA_LIVE_ENABLED=false`)

---

## 1. Exact Files Modified or Created
- **Created:**
  - `backend/application/e2_methodology/e2_adapter.py` (ST-1/ST-2/Evidence Fusion -> E2 input adapter with field-level & graph provenance tracing)
  - `tests/integration/test_final04b_r1_runtime_readiness.py` (Checkpoints A–F isolated E2E & HTTP boundary suite)
  - `docs/research_finalization/FINAL04B_R1_RUNTIME_READINESS_REPORT.md`
- **Modified:**
  - `backend/application/e2_methodology/__init__.py` (exports `adapt_application_to_e2_inputs`)
  - `backend/application/e2_methodology/providers.py` (pinned `gpt-oss:20b` digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `1800s` timeout, `MXFP4` quantization, retained options `temperature=0.0`/`num_gpu=0`/`num_ctx=16384`/`num_predict=6144`, `CONTROLLED_LLM_ENABLED` check, unknown provider rejection, distinct `MODEL_DIGEST_MISMATCH` / `PROVIDER_TIMEOUT` / `PROVIDER_HTTP_ERROR` / `PROVIDER_MALFORMED_RESPONSE` / `PROVIDER_DISABLED` error codes)
  - `backend/application/e2_methodology/e2_pipeline.py` (preserves `"unknown"` logsource instead of defaulting to `process_creation`; strict alias rejection in `predicate_groups`, `graph_evidence_aliases`, `global_required_claims`, `branch_local_required_claims`, `alternative_claim_groups`; runtime `artifacts_root` resolution; measured stage durations; `provider_executed` vs `abstention_origin`; terminal `manifest.json`, `retrieved_evidence.json`, effective `selection_request.json`, `canonical_spec.json`, and `validation.json` persisted across all outcomes)
  - `backend/application/services/generation_workflow_service.py` (rejects unknown methodology; adds `create_pending_run` + `existing_run_id` for `async_exec` with duplicate `RUNNING` guard; prevents Stage 5 from overwriting `task03j_e2_brgdg_v1` with `FLAT_RETRIEVAL_NO_KG`; fixes `SigmaRuleRecord` schema mapping + incremental rule `version`; real measured durations; `MODEL_ABSTENTION` vs `PREFLIGHT_FEASIBILITY`; accurate Stage 8/9/10/11 failure attribution; refreshes `rule_id` on `GenerationRunDTO`)
  - `backend/api/routes/generation.py` (implements `async_exec=True` returning `202 Accepted` with independent SQLAlchemy session `BackgroundTasks` execution and duplicate-run `409 Conflict` guard; rejects unknown methodology with `400 UNKNOWN_METHODOLOGY`)
  - `frontend/src/types/generation.ts` (adds `methodology`, `provider_mode`, `async_exec` to `GenerationCreateRequest`)
  - `frontend/src/views/TicketsView.vue` (`handleGenerateSigmaRule` explicitly requests `methodology: 'task03j_e2_brgdg_v1'` and routes to `/workspace?runId=...`)
  - `frontend/src/components/tickets/TicketInspectorDrawer.vue` (displays `RUNNING`, `ABSTAINED`, and `COMPLETED` states with **Open in 5-Phase Workspace**)
  - `tests/integration/test_final04b_e2_methodology_integration.py` (aligned `ollama` disabled assertion to `PROVIDER_DISABLED`)

## 2. Root Causes Corrected
1. **ST-1 Observable Field Loss:** `NormalizedObservable` stores IOCs in `type`/`normalized_value` rather than `normalized_fields`, and raw telemetry headers (`Image:`, `CommandLine:`, `Platform:`, `Logsource:`) in `ticket.raw_content` were not parsed into `observed_records`, causing live tickets to abstain as `INSUFFICIENT_EVIDENCE`.
2. **Metadata Clause Pollution:** `Platform:` and `Logsource:` lines in `raw_content` were fed to `extract_behavioral_requirements_v2` as unmatched incident clauses (`UNRESOLVED`). `e2_adapter.py` now extracts them to ground `platform`/`logsource_category` (defaulting to `"unknown"`, never `"windows"`/`"process_creation"`) and strips pure metadata header lines from behavioral `description`.
3. **Architecture Overwrite & Rule Persistence Bugs:** Stage 5 (`KG_COMPLETED`) overwrote `generation_architecture = "FLAT_RETRIEVAL_NO_KG"` on E2 runs; `SigmaRuleRecord` used stale column names (`ticket_id`, `sigma_rule_hash`, `compilation_manifest_json`) and missing `ValidationStatusLevel` import; `GenerationRunDTO.rule_id` was `None` before session refresh.
4. **Provider & Alias Hardening:** `OllamaE2SelectionProvider` lacked full pinned digest verification and unified `1800s` timeout; `resolve_e2_provider("controlled")` ignored `CONTROLLED_LLM_ENABLED=false`; invalid aliases in `predicate_groups` and `graph_evidence_aliases` were silently skipped instead of rejected.

## 3. Field-Level ST-to-E2 Mapping Trace (`TKT-R1-POS-001`)
1. **Ingested Ticket (`POST /api/v1/tickets`):** `raw_content` with `Platform: windows`, `Logsource: process_creation`, `Image: C:\Windows\System32\certutil.exe`, `CommandLine: certutil.exe -decode payload.txt`.
2. **ST-1 / ST-2 (`TicketIngestionService` -> `TicketEnrichmentService`):** Normalizes ticket and generates retrieval query text.
3. **Evidence Fusion (`EvidenceFusionService`):** Preserves `CTI-REF-CERTUTIL-01` in `supporting_evidence` with `FLAT` origin provenance.
4. **`adapt_application_to_e2_inputs`:**
   - `parsed_raw_telemetry_fields`: `{"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil.exe -decode payload.txt"}`
   - `grounded_platform`: `"windows"`, `grounded_logsource_category`: `"process_creation"`
   - `reference_records`: `[{"evidence_id": "CTI-REF-CERTUTIL-01", "origin": "FLAT", ...}]`
5. **E2 Core (`gsel_v2` -> `task03j_e_brgdg` -> `task03j_e1_brgdg`):** Extracts 2 canonical candidates (`C01`: `CommandLine|contains|-decode`, `C02`: `Image|endswith|\certutil.exe`), passes feasibility, builds constrained prompt with `E2_RUNTIME_CONFIG`, verifies `C0` + `P43-P46` behavioral completeness, compiles deterministic Sigma YAML, and validates with `ExternalSigmaValidator`.

## 4. API Execution Sequence
1. `POST /api/v1/tickets` -> `201 Created` (`ticket.id`)
2. `POST /api/v1/tickets/{ticket.id}/generation-runs` (`{"methodology": "task03j_e2_brgdg_v1", "provider_mode": "controlled", "async_exec": false|true}`) -> `201 Created` (sync) or `202 Accepted` (async `RUNNING`)
3. `GET /api/v1/generation-runs/{run_id}` -> `200 OK` (`status="COMPLETED"`, `current_stage="RULE_READY"`, `rule_id`, `steps` 1–12)
4. `GET /api/v1/rules/{rule_id}` -> `200 OK` (non-empty validated `sigma_yaml`)
5. `GET /api/v1/generation-runs/{run_id}/research-trace`, `/phase3-scientific-trace`, `/stage9-diagnostics`, `/transformation-trace`, `/conformance-evidence` -> `200 OK`
6. `GET /api/v1/rules/{rule_id}/evaluation-runs` -> `200 OK`, `[]` (no historical FINAL01 attachment)

## 5. Actual Controlled E2E & Provider Mock Test Output
- **Pytest Command:**
  `.\.venv\Scripts\python.exe -m pytest tests/integration/test_final04b_r1_runtime_readiness.py tests/integration/test_final04b_e2_methodology_integration.py tests/integration/test_final04a_frozen_e2_replay.py tests/integration/test_research_trace_builder.py tests/test_authoritative_seed_loader.py -v --tb=short`
- **Observed Result:** **`19 passed, 1 warning in 19.63s`** (all 4 `test_final04b_r1_runtime_readiness.py` tests, both `test_final04b_e2_methodology_integration.py` tests, both `test_final04a_frozen_e2_replay.py` tests, `test_research_trace_builder.py`, and all 10 `test_authoritative_seed_loader.py` tests passed).
- **Provider Mock Coverage:** Verified `MODEL_DIGEST_MISMATCH` (0 `/api/chat` calls), `PROVIDER_TIMEOUT` (`1800s` config, `dispatch_count=1`), `PROVIDER_MALFORMED_RESPONSE`, `PROVIDER_DISABLED`, `UNKNOWN_PROVIDER`, `UNKNOWN_METHODOLOGY`, `MODEL_ABSTENTION` (`provider_executed=True`), `PREFLIGHT_FEASIBILITY` (`provider_executed=False`), `async_exec` `202` lifecycle, and 2-ticket run isolation.

## 6. Database and Artifact Persistence Locations
- **Database Tables (isolated SQLite in tests; `APP_DATABASE_URL` in runtime):** `security_tickets`, `generation_runs`, `generation_steps`, `evidence_snapshots`, `detection_specifications`, `sigma_rules`, `validation_runs`.
- **Run-Specific Artifacts Directory:** `data/run_artifacts/{run_id}/` containing `ticket_input.json`, `retrieved_evidence.json`, `candidate_registry.json`, `requirements.json`, `alias_map.json`, `selection_request.json`, `selection_response.json`, `verification.json`, `canonical_spec.json`, `sigma_rule.yml`, `validation.json`, and terminal `manifest.json`.

## 7. Frontend Data Continuity & Build Results
- `npx vue-tsc --noEmit` -> exit `0`.
- `npx vite build` -> exit `0` (`✓ 1905 modules transformed, built in 17.90s`).
- Official `npm run build` prebuild gate (`APP-4.4D`): fails as expected on pre-existing `backend/rule_execution/app44d_mde_mapping.py` hash mismatch (`Expected: fcbff100...`, `Found: b1994827...`) — neither bypassed nor modified.

## 8. Remaining Limitations
- Single-ticket live Ollama inference (`gpt-oss:20b`, `num_gpu=0`, `num_ctx=16384`, `num_predict=6144`) runs on CPU and requires up to `1800s` timeout; `async_exec=True` is recommended for interactive browser execution.
- Frozen research modules (`gsel_v2.py`, `task03j_*.py`, `task03g_evaluator.py`) require behavioral requirements in `raw_content` to align with reference-supported predicates (`ALLOWED_LOGSOURCE_FIELDS`).

## 9. Exact Windows PowerShell Startup Commands
- **Controlled Mode (Zero Real LLM Inference):**
```powershell
$env:APP_DATABASE_URL = "sqlite:///C:/CT502H/thesis-cti/data/app_demo.db"
$env:RESEARCH_RUNTIME_ENABLED = "true"
$env:CONTROLLED_LLM_ENABLED = "true"
$env:OLLAMA_LIVE_ENABLED = "false"
$env:OPENAI_LIVE_ENABLED = "false"
$env:WEBHOOKS_ENABLED = "false"
.\.venv\Scripts\python.exe -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000
```
- **Authorized Single-Ticket Live Ollama Mode (Isolated DB):**
```powershell
$env:APP_DATABASE_URL = "sqlite:///C:/CT502H/thesis-cti/data/app_ollama_smoke.db"
$env:RESEARCH_RUNTIME_ENABLED = "true"
$env:CONTROLLED_LLM_ENABLED = "false"
$env:OLLAMA_LIVE_ENABLED = "true"
$env:OLLAMA_BASE_URL = "http://127.0.0.1:11434"
$env:OLLAMA_MODEL = "gpt-oss:20b"
$env:OLLAMA_MODEL_DIGEST = "f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe"
$env:OLLAMA_TIMEOUT_SECONDS = "1800"
$env:WEBHOOKS_ENABLED = "false"
.\.venv\Scripts\python.exe -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000
```

## 10. Single-Ticket Manual Browser Verification Procedure
1. Start backend (Controlled Mode) and frontend (`Set-Location frontend; npm run dev`).
2. Open `http://127.0.0.1:5173/tickets`, click **Ingest Ticket**, enter a concrete telemetry report (`Platform: windows`, `Logsource: process_creation`, `Image: C:\Windows\System32\certutil.exe`, `CommandLine: certutil.exe -decode payload.txt`), and submit.
3. Click **Generate Detection Rule** in `TicketsView` / `TicketInspectorDrawer`; verify automatic navigation to `/workspace?runId=<new_run_id>`.
4. Inspect Phases 1–5 (`task03j_e2_brgdg_v1`, ticket/run IDs, specification, C0/behavioral verification, Sigma YAML, and empty downstream evaluation).
