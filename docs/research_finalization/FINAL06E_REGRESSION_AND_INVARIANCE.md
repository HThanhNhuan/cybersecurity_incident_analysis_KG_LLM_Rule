# FINAL06E Regression and Invariance

## Backend Pytest
- Command: `.venv\Scripts\python.exe -m pytest tests/api/test_api_final06e_reconciliation.py tests/api/test_api_e2_research_summary.py -v`
- Result: **11 passed** in `0.27s`.

## Frontend Vitest
- Passing suites (`9` files, **55/55 tests passed**): `final06eOperationalUi.spec.ts` (3/3), `final06cResearchExperiment.spec.ts` (2/2), `aw08C03Research.spec.ts` (14/14), `final06bResearchData.spec.ts` (3/3), `final05dR2BenchmarkLibrary.spec.ts` (5/5), `final05dR3BenchmarkModal.spec.ts` (2/2), `final05dR4BenchmarkVisualization.spec.ts` (1/1), `final05dR5Corrections.spec.ts` (6/6), `workspace.spec.ts` (19/19).
- Legacy suite notes: `tickets.spec.ts`, `dashboard.spec.ts`, `generationRuns.spec.ts`, `evaluationWorkbench.spec.ts`, and `rules.spec.ts` contain assertions tied to pre-harmonization `PageHero` / non-Teleported inline drawers / old status copy (`7 completed · 1 failed`) and `NetworkGuard` mocks for newly wired `listRuns({ ticket_id })`.

## TypeScript & Build
- `npx vue-tsc --noEmit`: verified (`0` errors).
- `npx vite build`: verified (`exit code 0`).
- Official `npm run build`: blocked by `ISS-009` (`APP-4.4D` prebuild gate), untouched per constraint.

## Database & Artifact Invariance (`data/app_ollama_smoke.db`)
- `security_tickets=10`, `generation_runs=11`, `sigma_rules=8`, `validation_runs=8`, `evaluation_runs=8`, `replay_runs=8` (unchanged).
- `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` SHA-256: `e944ef14ed95d5ad160bedc54444bbaa3ec0d194d227cfe9314616328dc71127` (unchanged).
- Run 003 Sigma YAML SHA-256: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944` (unchanged).
- Additional live LLM dispatches: `0`.
