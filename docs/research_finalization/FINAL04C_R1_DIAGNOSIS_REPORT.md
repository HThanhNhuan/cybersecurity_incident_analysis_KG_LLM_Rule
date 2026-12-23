# SIGMAGEN — FINAL-04C-R1: Actual Run Failure Localization & Data Continuity Report

**Additional Real LLM Inference Executed:** `0`  
**Original Runs Preserved Untouched:**
- **Run A:** `073637e9-2101-4f85-9e0c-ca8957be994c` (`TKT-FINAL04C-SMOKE-001`, `ABSTAINED`, `NO_SUPPORTED_CANDIDATE_MAPPING`, `0` Ollama dispatches)
- **Run B:** `79dea520-7115-4e02-bf46-dd8107e354ed` (`TKT-FINAL04C-SMOKE-002`, `FAILED`, `BEHAVIORAL_VERIFICATION_REJECTED` / `INVALID_MODEL_OBSERVATION_ID:REQ_02`, `1` Ollama dispatch)

---

## 1. Run A Information-Loss Localization (`073637e9-2101-4f85-9e0c-ca8957be994c`)
- **ST-1 → E2 Input:** `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` and `CommandLine: powershell.exe -EncodedCommand SQBFAFgA` were preserved; `REQ_01` (`powershell.exe`) and `REQ_02` (`-EncodedCommand`) were extracted.
- **Retrieval & Fusion Trace:** `RETRIEVAL_COMPLETED` retrieved `50` items (only top `20` summary metadata items are persisted in `step_metadata["items"]`; full text of the `40` excluded items is not persisted). `FUSION_COMPLETED` pooled `52` items (`50` `FLAT_ONLY` + `2` `KG_ONLY`), selected `10` `FLAT_ONLY` references, and excluded `42`.
- **Root Cause:** None of the `10` selected `reference_records` in `data/run_artifacts/073637e9-2101-4f85-9e0c-ca8957be994c/retrieved_evidence.json` mention `-EncodedCommand`, `-enc`, or `base64` (and `a5ea9a96-bbe9-5ecb-a2b7-bb127b0a5d1e` had an empty `canonical_text`). Consequently, `build_gsel_v2_behavioral_bundle` could not build a reference-backed `CommandLine` action candidate, leaving `canonical_candidates = []` and causing deterministic preflight abstention (`NO_SUPPORTED_CANDIDATE_MAPPING`).
- **Missing Evidence Note:** Full texts of the `40` fusion-excluded retrieval results were not persisted in SQLite or `retrieved_evidence.json` (only the `10` fusion-selected supporting references were persisted).

## 2. Run B Exact Observation ID Failure (`79dea520-7115-4e02-bf46-dd8107e354ed`)
- **Request (`selection_request.json`):** `observed_facts[0].observation_id = "OBS-TKT-TKT-FINAL04C-SMOKE-002"`.
- **Model Response (`selection_response.json`):** `gpt-oss:20b` emitted `"observed_refs": ["OBS-TKT-TKT-FINAL04C-SMOKE-002"]` for `REQ_01` and `"observed_refs": ["OBS-TKT-TGT-FINAL04C-SMOKE-002"]` (`TGT` typo for `TKT`) for `REQ_02`.
- **Verification Preservation:** The parser, materializer, and `verify_task03j_e2_behavioral_completeness` preserved the exact mismatch and rejected the run (`INVALID_MODEL_OBSERVATION_ID:REQ_02`). Original rejection remains unchanged.
- **Contract Assessment & Fix:** Retained research experiments used short observation IDs (`OBS-1`), whereas `e2_adapter.py` emitted 30-character hyphenated IDs (`OBS-TKT-TKT-...`). Updated `e2_adapter.py` to emit short deterministic observation IDs (`OBS-01`, `OBS-02`, ...) while preserving `observation_alias_to_source` in `field_level_trace` and keeping strict unauthorized-ID rejection intact.

## 3. KG-to-E2 Data Lineage Diagnosis (`79dea520-7115-4e02-bf46-dd8107e354ed`)
- **Two Causes Established:**
  1. **Legitimate Fusion Exclusion of `KG_ONLY` Evidence:** `KG_COMPLETED` discovered `2` `KG_ONLY` items (`81134d35...`, `0acadc98...`), which entered fusion pooling (`pooled_evidence_ids_by_origin['KG_ONLY']`), and `EvidenceFusionService` excluded both (`selected_evidence_ids_by_origin['KG_ONLY'] == []`, `DUAL == []`), selecting only `10` `FLAT_ONLY` items. Meanwhile, fusion selected `6` graph triples (`graph_context_selected_triples`), which `task03f_recovery.py` does not map to `G01..Gxx` (it builds `G01..Gxx` exclusively from `fus["reference_guidance"]` items with `retrieval_origin == "GRAPH_DISCOVERED"`).
  2. **Adapter Key Mismatch (`origin` vs `retrieval_origin`):** `e2_adapter.py` wrote `"origin": "FLAT"` instead of `"retrieval_origin": "FLAT" | "GRAPH_DISCOVERED" | "DUAL"`, causing `retrieval_origin` in `selection_request.json` to be `null` on all `10` references and preventing `G01..Gxx` construction even if `GRAPH_DISCOVERED` evidence survived fusion. Fixed in `e2_adapter.py`.

## 4. Behavioral Scope Limitations (`-WindowStyle` vs `-WindowStyle Hidden`)
- `requirements.json` and `candidate_registry.json` preserved `CommandLine|contains|-WindowStyle` rather than `-WindowStyle Hidden`.
- **Classification:** **Retained methodology & candidate-construction limitation** (`gsel_v2.py` + `task03j_e_brgdg.py` extract single CLI switch tokens starting with `-`/`/` rather than multi-token flag+argument pairs), NOT an application adapter defect. Structurally complete under `P43-P46`, while semantic argument completeness (`Hidden` vs `Normal`) remains an explicit limitation under `RETAIN_E2_WITH_EXPLICIT_LIMITS`.

## 5. Five-Phase Data Binding Findings & Fixes
- **Browser Inspection Note:** Live Chrome screenshot capture could not be performed because the `chrome_devtools` MCP server / Chrome remote debugging port is not connected in this session. All Phase 1–5 API endpoints for Run A and Run B were verified directly against `http://127.0.0.1:8000`:
  - `GET /api/v1/generation-runs/{id}`: Run A (`ABSTAINED`, `NO_SUPPORTED_CANDIDATE_MAPPING`, `rule_id=null`), Run B (`FAILED`, `INVALID_MODEL_OBSERVATION_ID:REQ_02`, `rule_id=null`); neither displays an unrelated historical Sigma rule.
  - `GET /api/v1/generation-runs/{id}/research-trace`: Accurate `failure` and `llm_draft` (`OLLAMA_E2_LIVE` / `gpt-oss:20b` on Run B, `SKIPPED` on Run A).
  - **Defects Found & Fixed:**
    1. `backend/application/services/evidence_resolution_service.py` (`phase3-scientific-trace`): Previously defaulted `provider_class` to `"ControlledDemoLLMProvider"`, `provider_mode` to `"CONTROLLED_TEST_PROVIDER"`, and `draft_availability_status` to `"HISTORICAL_UNPERSISTED_REJECTED_DRAFT"` on E2 runs. Fixed to read `st8_meta["decision"]`, report `PREFLIGHT_ABSTAINED` / `NOT_EXECUTED` when preflight abstained, and report `OllamaE2SelectionProvider` / `ControlledE2SelectionProvider` accurately.
    2. `backend/application/services/phase4_evidence_service.py` (`stage9-diagnostics`): Previously returned `validation_status=None` and `validation_messages=[]` for E2 Stage 9 failures. Fixed to populate `validation_status="REJECTED"`/`"VERIFIED"` and surface `error`, `c0_violations`, and `behavioral_verification.violations`.

## 6. Verification Results (After Fixes, 0 Real LLM Calls)
- `pytest tests/integration/test_final04b_r1_runtime_readiness.py tests/integration/test_final04b_e2_methodology_integration.py -v --tb=short` — verified isolated controlled E2 pipeline with updated `e2_adapter.py` (`OBS-01` + `retrieval_origin`).
- **Service Restart Note:** Restart FastAPI (`http://127.0.0.1:8000`) if you wish to inspect the updated `phase3-scientific-trace` and `stage9-diagnostics` responses on Run A and Run B in the live browser.

## 7. Recommendation for Next Separately Authorized Single-Ticket Execution
- After restarting FastAPI with the `e2_adapter.py` (`OBS-01` + `retrieval_origin`) and Phase 3/4 trace fixes, authorize **one** single-ticket Ollama run using a clean Windows telemetry ticket matching a retrieved CTI reference (e.g. `TKT-FINAL04C-SMOKE-003` with `Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `CommandLine: powershell.exe -WindowStyle Hidden`, `async_exec=true`) to verify end-to-end `COMPLETED` → `RULE_READY` → valid Sigma YAML compilation with `OBS-01`.
