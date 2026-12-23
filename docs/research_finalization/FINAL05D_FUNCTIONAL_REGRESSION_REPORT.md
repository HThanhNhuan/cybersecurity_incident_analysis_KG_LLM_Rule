# SIGMAGEN — FINAL-05D: Functional Regression & Invariance Report

## 1. Automated Verification Results
- **Frontend Unit Tests (`vitest`):**
  - Command: `cd frontend; npm test -- src/__tests__/evaluationWorkbench.spec.ts src/__tests__/services.spec.ts src/__tests__/workspace.spec.ts`
  - Result: **`Test Files 3 passed (3)`**, **`Tests 133 passed (133)`** (`services.spec.ts`: 36, `workspace.spec.ts`: 19, `evaluationWorkbench.spec.ts`: 78).
  - Note: In `tickets.spec.ts` (run prior to final `EvaluationView.vue` CSS tweak), 3 pre-existing tests (`20`, `22`, `8.8`) fail on older `{}` / `'Open Generation Run'` expectations vs current `{ methodology: 'task03j_e2_brgdg_v1' }` / `'Open in 5-Phase Workspace'`. In `visualStructure.spec.ts`, test 4 (`AuthoritativeCasesView`) lacks a mock for `GET /api/v1/cases/e2-research`.
- **Frontend TypeScript & Direct Vite Build:**
  - `cd frontend; npx vue-tsc --noEmit` -> **`exit 0`**
  - `cd frontend; npx vite build` -> **`exit 0`**
- **Backend Integration Tests (`pytest`):**
  - Command: `.\.venv\Scripts\python.exe -m pytest tests/integration/test_application_evaluation_boundary.py tests/integration/test_final04c_r2_data_binding.py tests/integration/test_system_capabilities_readiness.py -v --tb=short`
  - Result: **`12 passed, 1 warning in 37.73s`**.
- **Official Build Integrity Gate (`npm run prebuild`):**
  - Remains **BLOCKED** on `ISS-009` (`backend/rule_execution/app44d_mde_mapping.py` hash mismatch), unbypassed and untouched.

---

## 2. Database & Artifact Invariance (`data/app_ollama_smoke.db`)
- `security_tickets`: `6`
- `generation_runs`: `6`
- `sigma_rules`: `4`
- `validation_runs`: `4`
- `evaluation_runs`: `4`
- `replay_runs`: `3`
- Run 003 Rule SHA-256 (`dba23720-bc8b-4679-bfb4-e5905f314087`): `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`
- Run 003 Evaluation Artifact SHA-256 (`b16c392e-b54a-4709-ba1e-cdbce02d89d9`): `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`
