# FINAL-05D-R4 Regression Results

## 1. Frontend Typechecking & Build
- `npx vue-tsc --noEmit`: **PASSED** (exit code `0`).
- `npx vite build`: **PASSED** (`5.75s`, exit code `0`). Official `npm run prebuild`/`npm run build` remains blocked by pre-existing `ISS-009` (`APP-4.4D`, untouched).

## 2. Frontend Vitest Suites (7 / 7 files, 145 / 145 tests PASSED)
- `src/__tests__/final05dR4BenchmarkVisualization.spec.ts`: **1 / 1 PASSED**
- `src/__tests__/final05dR3BenchmarkModal.spec.ts`: **2 / 2 PASSED**
- `src/__tests__/final05dR2BenchmarkLibrary.spec.ts`: **5 / 5 PASSED**
- `src/__tests__/final05dR1Workbenches.spec.ts`: **4 / 4 PASSED**
- `src/__tests__/evaluationWorkbench.spec.ts`: **78 / 78 PASSED**
- `src/__tests__/services.spec.ts`: **36 / 36 PASSED**
- `src/__tests__/workspace.spec.ts`: **19 / 19 PASSED**

## 3. Database & Artifact Invariance
- Run 003 Sigma YAML SHA-256 unchanged: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`.
- Run 003 `evaluation_result.json` SHA-256 unchanged: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`.
- Zero live LLM calls, zero new generation runs, zero new evaluations, zero new replays, and zero new frozen projections occurred.
