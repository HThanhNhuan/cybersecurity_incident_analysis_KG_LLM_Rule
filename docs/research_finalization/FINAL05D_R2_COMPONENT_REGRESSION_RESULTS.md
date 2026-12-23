# FINAL-05D-R2 Component Regression & Build Results

## 1. TypeScript Check & Vite Build
- `npx vue-tsc --noEmit`: **PASSED** (exit code `0`).
- `npx vite build`: **PASSED** (`dist/` built in `5.56s`, exit code `0`).
- Note: Official `npm run prebuild` / `npm run build` remains blocked by pre-existing `ISS-009` (`APP-4.4D`, untouched).

## 2. Frontend Vitest Suites
- `src/__tests__/final05dR2BenchmarkLibrary.spec.ts`: **5 / 5 PASSED**
  - Renders all 16 E2 cases (`15` positive, `1` negative control, `13` compiled, `3` abstained), valid numeric SIED tuples, `NON_DETERMINATE_ONLY`, `Manifest Digest Recorded` (without `Manifest Verified`), and Legacy Frozen Demo tab isolation (`3 Cases`).
  - Search by title/`case_id`, outcome/role/logsource filters, empty filtered state, and `Reset Filters`.
  - Unknown role (`UNCLASSIFIED_ROLE` preserved, not converted to `Positive`), missing fields (`Not Recorded`), and non-abstained `FAILED_VERIFICATION` not counted as `Abstained`.
  - Read-only Selected Case Inspector (`openFrozenE2` not called on inspect) and explicit `Open in Analysis Workspace` navigation (`/workspace?runId=...&caseId=...`).
  - Error state rendering on E2 fetch failure.
- `src/__tests__/final05dR1Workbenches.spec.ts`: **4 / 4 PASSED**
- `src/__tests__/evaluationWorkbench.spec.ts`: **78 / 78 PASSED**
- `src/__tests__/services.spec.ts`: **36 / 36 PASSED**
- `src/__tests__/workspace.spec.ts`: **19 / 19 PASSED**
- `src/__tests__/visualStructure.spec.ts`: **19 / 21 PASSED** (Section 4 `/cases` now **PASSED**; remaining 2 failures are pre-existing in untouched Dashboard Section 1 and Tickets Section 2).

## 2. Database & Artifact Invariance
- Run 003 Sigma YAML SHA-256 unchanged: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`.
- Run 003 `evaluation_result.json` SHA-256 unchanged: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`.
- Zero live LLM calls, zero evaluation/replay executions, and zero frozen projections triggered by tests.
