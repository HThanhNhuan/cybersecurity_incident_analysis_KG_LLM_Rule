# FINAL06E-R2 — Verification & Test Results

- **Backend Pytest (`.venv\Scripts\pytest.exe tests/api/test_api_final06e_reconciliation.py tests/api/test_api_e2_research_summary.py -v`):**
  - `11 passed` in `0.35s` (0 failed, 1 Starlette deprecation warning).
- **TypeScript & Vite Production Build:**
  - `npx vue-tsc --noEmit`: `TSC_EXIT=0` (0 errors).
  - `npx vite build`: `BUILD_EXIT=0` (`✓ built in 10.81s`).
  - `ISS-009` (`APP-4.4D`) and official `npm run build` integrity gate remain untouched.
- **Frontend Vitest Suites:**
  - `src/tests/final06eR1OperationalUi.spec.ts`: `8 passed` (0 failed — covers status/origin presentation, `eventOutcomeAdapter` 3-row Schtasks ledger & contradiction checks, `RunDetailTabsPanel` 4-phase grouping & `NOT_RECORDED`, `E2MechanismWalkthroughCard` explicit preflight vs `NOT_RECORDED`, `Phase5Evaluation` `REASON_NOT_RECORDED`, and `EvaluationView` `execution_origin` selector).
  - `src/__tests__/final06eOperationalUi.spec.ts`: `3 passed` (0 failed).
  - `src/__tests__/evaluationWorkbench.spec.ts`: `78 passed` (0 failed, including updated Tests 19, 21, 64 for compact replay outcomes table & `CompactModuleHeader`).
  - Research & Benchmark suites (`final05dR2–R5`, `final06bResearchData`, `final06cResearchExperiment`, `aw08C03Research`, `workspace`): all passed in the preceding run (`51/51` across those suites).
  - Legacy triage baseline (`dashboard.spec.ts`, `tickets.spec.ts`, `generationRuns.spec.ts`, `rules.spec.ts`): remaining failures are catalogued per-test in `FINAL06E_R2_REGRESSION_FAILURE_TRIAGE.csv` (63 rows from pre-fix baseline, with `evaluationWorkbench.spec.ts` 3/3 resolved to passing).
