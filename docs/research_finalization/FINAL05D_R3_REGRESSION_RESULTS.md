# FINAL-05D-R3 Regression Results

## 1. Frontend Typechecking & Build
- `npx vue-tsc --noEmit`: **PASSED** (exit code `0`).
- `npx vite build`: **PASSED** (`10.03s`, exit code `0`). Official `npm run prebuild`/`npm run build` remains blocked by pre-existing `ISS-009` (`APP-4.4D`, untouched).

## 2. Frontend Vitest Suites (6 / 6 files, 144 / 144 tests PASSED)
- `src/__tests__/final05dR3BenchmarkModal.spec.ts`: **2 / 2 PASSED**
  - URL-backed modal open, all 5 tabs, Prev/Next within filtered cohort, `NON_DETERMINATE_ONLY` abstention display, `Escape`-to-close, zero `openFrozenE2` calls.
  - `activeInvestigation.ts` `pub_05_splunk_schtasks` lineage resolves `VERIFIED`; mismatched `runId` remains `INVALID`.
- `src/__tests__/final05dR2BenchmarkLibrary.spec.ts`: **5 / 5 PASSED**
- `src/__tests__/final05dR1Workbenches.spec.ts`: **4 / 4 PASSED**
- `src/__tests__/evaluationWorkbench.spec.ts`: **78 / 78 PASSED**
- `src/__tests__/services.spec.ts`: **36 / 36 PASSED**
- `src/__tests__/workspace.spec.ts`: **19 / 19 PASSED**

## 3. Backend Pytest Suite (13 / 13 tests PASSED)
- `tests/integration/test_final05d_r3_frozen_e2_detail.py`: **1 / 1 PASSED** (tested `pub_05_splunk_schtasks`, `pub_03_otrf_esentutl_sam_copy`, `pub_04_otrf_psh_httplistener`, `syn_08_insufficient_evidence_ctrl`, and `404` unknown case on isolated in-memory SQLite).
- `tests/integration/test_application_evaluation_boundary.py`, `test_final04c_r2_data_binding.py`, `test_system_capabilities_readiness.py`: **12 / 12 PASSED**.

## 4. Database & Artifact Invariance
- Run 003 Sigma YAML SHA-256 unchanged: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`.
- Run 003 `evaluation_result.json` SHA-256 unchanged: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`.
- **Pending:** Live browser visual acceptance of the Benchmark Case Detail Modal after FastAPI restart.
