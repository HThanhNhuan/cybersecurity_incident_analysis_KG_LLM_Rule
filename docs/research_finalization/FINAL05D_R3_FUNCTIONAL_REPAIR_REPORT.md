# FINAL-05D-R3 Functional Repair Report

## 1. Presentation Architecture Amendment: Near-Full-Screen Benchmark Case Detail Modal
- Created `frontend/src/components/cases/BenchmarkCaseDetailModal.vue` using Vue `<Teleport to="body">` (`94vw` × `92dvh`, full-screen at `<=768px`, Azure Lavender light theme).
- Structure: fixed header (title, case ID, cohort, outcome, close `×`), 4 compact summary cards, sticky 5-tab bar (`Overview`, `Evidence & Grounding`, `Rule & Verification`, `Evaluation`, `Artifacts & Reproducibility`), independently scrollable body, and fixed footer (`Previous Case`, `Case X of Y`, `Next Case`, `Close Details`).
- Accessibility: `role="dialog"`, `aria-modal="true"`, `Escape`-to-close, focus trapping (`Tab`/`Shift+Tab`), focus restoration on close, and background `document.body` scroll locking.
- URL-backed modal state in `frontend/src/views/AuthoritativeCasesView.vue`: `/cases?cohort=...&case=...&tab=...` supporting direct URL access, refresh, back/forward, and modal closing without losing library filters/scroll position.
- Clicking `View Details` (E2 or Legacy) opens the modal strictly read-only without invoking `caseService.openFrozenE2`.

## 2. Read-Only Frozen E2 Detail Backend Endpoint
- Added `FrozenE2ReplayLoader.get_m3_case_detail(case_id)` in `backend/application/seed/frozen_e2_replay_loader.py`, `FrozenE2CaseDetail` in `backend/api/schemas/cases.py`, and `GET /api/v1/cases/e2-research/{case_id}/detail` in `backend/api/routes/cases.py`.
- Verifies manifest & cell integrity via `verify_cell_integrity(case_id)` before returning observed facts, reference guidance, graph evidence, behavioral requirements, canonical candidates, recorded inference metadata, Sigma YAML, SIED ledger events, and verified source artifact hashes (0 DB writes, 0 LLM calls).

## 3. E2 Lineage Reconciliation
- Updated `frontend/src/stores/activeInvestigation.ts` so `verify()` recognizes E2 frozen cases from `caseService.listFrozenE2()` when `/cases/authoritative/{caseId}` returns `404`, while continuing to reject mismatched `projected_run_id` or unknown cases as `INVALID`.
- Preserved `AnalysisWorkspaceView.vue`, Phase 1–5 components, and `ResearchExperiment` untouched.

## 4. Service Restart Requirement
- **FastAPI restart required** so the running backend at `http://127.0.0.1:8000` serves `GET /api/v1/cases/e2-research/{case_id}/detail`.
