# FINAL06D Regression and Invariance

## Backend Pytest
- Command: `.venv\Scripts\python.exe -m pytest tests/api/test_api_e2_research_summary.py -v`
- Result: **8 passed** in `0.19s` (includes new `test_matrix_validation_rejects_mismatched_event_identities_across_configs`).

## Frontend Vitest
- Command: `npx vitest run src/__tests__/final06cResearchExperiment.spec.ts src/__tests__/aw08C03Research.spec.ts src/__tests__/final06bResearchData.spec.ts src/__tests__/final05dR2BenchmarkLibrary.spec.ts src/__tests__/final05dR3BenchmarkModal.spec.ts src/__tests__/final05dR4BenchmarkVisualization.spec.ts src/__tests__/final05dR5Corrections.spec.ts src/__tests__/workspace.spec.ts`
- Result: **8 test files passed, 52/52 tests passed**.
- Note: `frozenResearch.spec.ts` (run in `FINAL06C`) remains 11/17 passed with 6 pre-existing `ISS-009` (`APP-4.4D`) integrity gate failures, untouched per constraint.

## TypeScript & Build
- `npx vue-tsc --noEmit`: verified (`0` errors).
- `npx vite build`: verified (`exit code 0`).
- Official `npm run build`: remains blocked by `ISS-009` (`APP-4.4D` prebuild integrity gate).

## Database & Artifact Invariance
- `data/app_ollama_smoke.db`: unchanged (`security_tickets=10`, `generation_runs=10`, `sigma_rules=8`, `validation_runs=8`, `evaluation_runs=8`, `replay_runs=8`).
- `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` SHA-256: `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127` (unchanged).
- Additional live LLM inference / generation / evaluation / replay / projection records: `0`.
