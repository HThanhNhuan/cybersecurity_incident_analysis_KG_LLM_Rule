# FINAL06E-R1 — Verification & Test Results

- **Backend Pytest (`.venv\Scripts\pytest.exe tests/api/test_api_final06e_reconciliation.py tests/api/test_api_e2_research_summary.py -v`):**
  - `11 passed` in `0.42s` (0 failed, 1 Starlette deprecation warning).
- **TypeScript & Vite Production Build:**
  - `npx vue-tsc --noEmit`: `TSC_EXIT=0` (0 errors).
  - `npx vite build`: `BUILD_EXIT=0` (`✓ built in 7.21s`).
  - Note: `npm run build` remains gated by untouched `ISS-009` (`APP-4.4D`).
- **Frontend Vitest Suites:**
  - `src/tests/final06eR1OperationalUi.spec.ts`: `4 passed` (0 failed).
  - `src/__tests__/final06eOperationalUi.spec.ts`: `3 passed` (0 failed, after updating ticket inspector origin label assertion to `Live Generation`).
  - `src/__tests__/final05dR2BenchmarkLibrary.spec.ts` (5), `final05dR3BenchmarkModal.spec.ts` (2), `final05dR4BenchmarkVisuals.spec.ts` (passed), `final05dR5Corrections.spec.ts` (6), `final06bResearchData.spec.ts` (3), `final06cResearchExperiment.spec.ts` (2), `aw08C03Research.spec.ts` (14), `workspace.spec.ts` (19): all passed.
  - Pre-existing legacy Vitest suites (`dashboard.spec.ts`, `tickets.spec.ts`, `generationRuns.spec.ts`, `rules.spec.ts`, `evaluationWorkbench.spec.ts`) still report `61 failed | 206 passed` (combined run with `final06eR1` & `final06e`) due to pre-existing `FINAL05D`/`FINAL06E` structural/copy changes (`PageHero` → `CompactModuleHeader`, `Teleport`-backed `CenteredDetailModal`, `{ methodology: 'task03j_e2_brgdg_v1' }` in `generate()`, etc.). No scientific assertions or `NetworkGuard` checks were weakened.
- **Database & Artifact Invariance:**
  - `data/app_ollama_smoke.db`: unchanged (`security_tickets=10`, `generation_runs=12`, `sigma_rules=8`, `validation_runs=8`, `evaluation_runs=8`, `replay_runs=8`).
  - Run 003 Sigma YAML SHA-256: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944` (`MATCH: True`).
  - Run 003 `evaluation_result.json` SHA-256: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb` (`MATCH: True`).
