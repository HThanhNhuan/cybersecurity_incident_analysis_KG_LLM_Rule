# FINAL05D-R5 Regression Results

## 1. Frontend Typechecking & Build
- `npx vue-tsc --noEmit`: **PASSED** (exit code `0`).
- `npx vite build`: **PASSED** (`5.73s`, exit code `0`). Official `npm run prebuild`/`npm run build` remains blocked by pre-existing `ISS-009` (`APP-4.4D`, untouched).

## 2. Frontend Vitest Suites (8 / 8 files, 151 / 151 tests PASSED)
- `src/__tests__/final05dR5Corrections.spec.ts`: **6 / 6 PASSED** (candidate alias/selection/compilation separation, structured `Requirement-to-Candidate Mapping`, `activeInvestigation` isolation, Boolean AST for `A and B`, `A or B`, `(A and B) or C`, `A and (B or C)`, and fallback on `1 of selection*`).
- `src/__tests__/final05dR4BenchmarkVisualization.spec.ts`: **1 / 1 PASSED**
- `src/__tests__/final05dR3BenchmarkModal.spec.ts`: **2 / 2 PASSED**
- `src/__tests__/final05dR2BenchmarkLibrary.spec.ts`: **5 / 5 PASSED**
- `src/__tests__/final05dR1Workbenches.spec.ts`: **4 / 4 PASSED**
- `src/__tests__/evaluationWorkbench.spec.ts`: **78 / 78 PASSED**
- `src/__tests__/services.spec.ts`: **36 / 36 PASSED**
- `src/__tests__/workspace.spec.ts`: **19 / 19 PASSED**

## 3. Backend Pytest Suite (13 / 13 tests PASSED)
- `tests/integration/test_final05d_r3_frozen_e2_detail.py`: **1 / 1 PASSED** (verified all 16 E2 M3 cases via `GET /api/v1/cases/e2-research` + `/detail`, reconciled digests, `model_selected_canonical_ids`, `compiled_canonical_ids`, `RESPONSE_CONTENT_VERIFIED`, `IDENTITY_VERIFIED`).
- `tests/integration/test_application_evaluation_boundary.py`, `test_final04c_r2_data_binding.py`, `test_system_capabilities_readiness.py`: **12 / 12 PASSED** (`11.45s`).

## 4. Database & Artifact Invariance
- Run 003 Sigma YAML SHA-256 unchanged: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`.
- Run 003 `evaluation_result.json` SHA-256 unchanged: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`.
