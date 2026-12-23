# FINAL06C Regression Results

## Backend Pytest
- Command: `.venv\Scripts\python.exe -m pytest tests/api/test_api_e2_research_summary.py -v`
- Result: **7 passed** in `0.20s` (covers 80-cell / 285-row reconciliation, unrounded M2_B F1 `73.68%`, artifact integrity semantics `VERIFIED_SHA256` vs `DIGEST_COMPUTED_ONLY`, duplicate `event_uid` rejection, zero-denominator `None`, missing manifest fail-closed, and read-only `405` on `POST`).

## Frontend Vitest
- Command: `npx vitest run src/__tests__/final06cResearchExperiment.spec.ts src/__tests__/aw08C03Research.spec.ts src/__tests__/final06bResearchData.spec.ts`
- Result: **3 test files passed, 19/19 tests passed** (`final06cResearchExperiment.spec.ts` 2/2, `aw08C03Research.spec.ts` 14/14, `final06bResearchData.spec.ts` 3/3).
- Benchmark Library & Workspace suites: `final05dR2BenchmarkLibrary.spec.ts` (5/5), `final05dR3BenchmarkModal.spec.ts` (2/2), `final05dR4BenchmarkVisualization.spec.ts` (1/1), `final05dR5Corrections.spec.ts` (6/6), `workspace.spec.ts` (19/19) → **33/33 passed**.
- `frozenResearch.spec.ts`: 11/17 passed; 6 failed solely due to pre-existing `ISS-009` (`APP-4.4D` integrity gate), untouched per constraint.

## TypeScript & Build
- `npx vue-tsc --noEmit`: exit code `0` (0 errors).
- `npx vite build`: exit code `0` (`✓ built in 5.97s`).
- Official `npm run build`: remains blocked by `ISS-009` (`APP-4.4D` prebuild integrity gate).
