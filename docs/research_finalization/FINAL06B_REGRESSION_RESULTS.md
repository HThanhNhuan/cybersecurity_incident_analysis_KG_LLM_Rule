# FINAL06B Regression Results

## Backend Pytest

Command: `.venv\Scripts\python.exe -m pytest tests/api/test_api_e2_research_summary.py -v`

- Result: `5 passed` in `0.17s`
- Coverage: 80-cell cohort accounting, 285-row SIED ledger reconciliation across all 5 configs (`D-A`, `D-G`, `M2_A`, `M2_B`, `M3`), M3 semantic & KG provenance counts, paired comparisons, separate benign robustness, BP-EGDG v1.2 isolation, zero-denominator `None` eligibility, fail-closed missing manifest, and read-only `405` on `POST`.

## Frontend Vitest

Command: `npx vitest run src/__tests__/final06bResearchData.spec.ts`

- Result: `3 passed` (`1 passed` file)
- Coverage: Gemini repeatability heatmap (`5/5`, `4/5`, `0/5`), BP-EGDG `Cond. FPR` vs `E2E Attack Recall` column separation + `PENDING_UPDATED_MANUSCRIPT`, and `useResearchStore.loadE2Summary()` error/success handling.
- Note on pre-existing `src/__tests__/aw08C03Research.spec.ts`: 8/14 tests fail under strict `NetworkGuard` because `ResearchExperiment.vue` calls `GET /api/v1/research/e2-summary` on mount and `aw08C03Research.spec.ts` does not mock that endpoint.

## TypeScript & Build

Command: `npx vue-tsc --noEmit; npx vite build`

- `vue-tsc --noEmit`: exit code `0` (0 errors)
- `vite build`: exit code `0` (`dist/` built in `11.59s`)
