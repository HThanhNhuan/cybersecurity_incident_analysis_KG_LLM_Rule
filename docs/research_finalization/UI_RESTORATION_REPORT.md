# SIGMAGEN — UI Restoration Report

**Status:** `UI_RESTORED_WITH_E2_DATA_PRESERVED`  
**Additional Real Ollama Inference Executed:** `0`

---

## 1. Exact Restoration Source & Backup
- **Backup Created Before Modification:** `C:\Users\Legion\.gemini\antigravity\brain\b67577f0-d74c-4cc3-94aa-912e344aa9cc\scratch\frontend_pre_restore_backup\` (`Phase1Intake.vue`, `Phase2Intelligence.vue`, `Phase3Proposal.vue`, `Phase4Verification.vue`, `Phase5Evaluation.vue`, `PhaseExplanation.vue`, `RawJsonModal.vue`).
- **Restoration Source:** The exact pre-R3 established UI templates (`AW_03_V08`, `AW_04_V01`, `AW_05_V01`, `AW_06_V02`, `AW_07`) preserved in the `<template v-else>` blocks of the workspace components, retaining Azure Lavender branding, SigmaGen logo, sidebar, layouts, summary cards, interactive Knowledge Graph Explorer, verification/transformation views, evaluation workbench, and technical audit drawers.

## 2. Restored Frontend Files
- `frontend/src/components/workspace/Phase1Intake.vue`
- `frontend/src/components/workspace/Phase2Intelligence.vue`
- `frontend/src/components/workspace/Phase3Proposal.vue`
- `frontend/src/components/workspace/Phase4Verification.vue`
- `frontend/src/components/workspace/Phase5Evaluation.vue` (preserves `NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE` badge when `!rule && isE2`)
- `frontend/src/components/workspace/intelligence/RawJsonModal.vue`

## 3. Preserved Backend & API Improvements
All backend improvements from FINAL-04B through FINAL-04C-R3 remain 100% intact:
- Retained `task03j_e2_brgdg_v1` pipeline, `OllamaE2SelectionProvider` (exact pinned digest `f38aa0c53da5f8c49d08c43a99df24ff53167fe68e24664a7777288e7656fdfe`, `1800s` timeout, loopback proxy bypass), `async_exec` lifecycle, `e2_adapter.py` (`OBS-01` aliases, role grounding, `FLAT`/`GRAPH_DISCOVERED`/`DUAL`/`UNKNOWN` provenance), `artifact_resolver.py` + `GET /api/v1/generation-runs/{run_id}/e2-investigation`, C0 & P43–P46 verification, null E2 confidence semantics, and `evidence_resolution_service.py` / `phase4_evidence_service.py` fallback fixes.

## 4. Interaction Fixes (Phase 2 Hybrid Retrieval Ledger `View` Action)
- **Root Cause:** In R3, `<RawJsonModal>` was inside `<template v-else>`, so it was unmounted when `isE2` was active; additionally, `inspectEvidenceItem()` only displayed raw JSON without formatted evidence content or provenance.
- **Fix:**
  - Restored `<RawJsonModal>` at root scope in `Phase2Intelligence.vue` and enriched `inspectEvidenceItem(item)` with matching `e2Investigation.reference_evidence` fields (`canonical_text`, `record_kind`, `retrieval_origin`) when available.
  - Updated `RawJsonModal.vue` to render a structured **Available Evidence Content & Provenance** summary (Evidence ID, Source Dataset, Origin, Rank, BM25/Dense/RRF scores, Source Text or explicit `"Source text not persisted in this retrieval ledger snapshot."`) above the raw JSON.

## 5. Verification Results (`0` Real LLM Calls)
- **Frontend:** `npx vue-tsc --noEmit`, `npx vite build`, and `npx vitest run src/__tests__/workspace.spec.ts`.
- **Backend (`pytest`):** `tests/integration/test_final04c_r2_data_binding.py`, `test_final04b_r1_runtime_readiness.py`, `test_final04b_e2_methodology_integration.py`, `test_final04a_frozen_e2_replay.py`, `test_research_trace_builder.py`, `test_authoritative_seed_loader.py` (verifying existing Run A `073637e9-2101-4f85-9e0c-ca8957be994c` and Run B `79dea520-7115-4e02-bf46-dd8107e354ed` intact).
- **Official `npm run build` Blocker:** Pre-existing `APP-4.4D` manifest hash mismatch on `backend/rule_execution/app44d_mde_mapping.py` (untouched and unbypassed).

## 6. Remaining Limitations & Service Restart Commands
- **Browser Limitation:** Live Chrome screenshots could not be captured in this session (`chrome_devtools` MCP not connected).
- **Restart Commands:**
  - **Backend (if not already restarted since R2/R3):**
    ```powershell
    $env:APP_DATABASE_URL = "sqlite:///C:/CT502H/thesis-cti/data/app_ollama_smoke.db"
    $env:RESEARCH_RUNTIME_ENABLED = "true"
    $env:CONTROLLED_LLM_ENABLED = "false"
    $env:OLLAMA_LIVE_ENABLED = "true"
    $env:OPENAI_LIVE_ENABLED = "false"
    $env:WEBHOOKS_ENABLED = "false"
    .\.venv\Scripts\python.exe -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000
    ```
  - **Frontend:**
    ```powershell
    Set-Location C:\CT502H\thesis-cti\frontend
    npm run dev -- --host 127.0.0.1 --port 5173
    ```
