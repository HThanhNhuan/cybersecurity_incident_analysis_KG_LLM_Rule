# FINAL-05D-R1 Component Regression & Build Results

## 1. Frontend Typechecking & Build
- `npx vue-tsc --noEmit`: **PASSED** (exit code `0`).
- `npx vite build`: **PASSED** (`dist/` built in `5.78s`, exit code `0`).
- Note: Official `npm run prebuild` / `npm run build` remains blocked by pre-existing `ISS-009` (`APP-4.4D` integrity gate, untouched per constraints).

## 2. Frontend Vitest Regression Suites
- `src/__tests__/final05dR1Workbenches.spec.ts`: **4 / 4 PASSED**
  - `RulesCatalogView` + real `DataTable`: row click across all 4 rules, `HIGH` vs `informational` distinction, failed detail non-fallback, rapid A→B race guard.
  - `EvaluationView`: `?rule_id=` → `?ruleId=` canonicalization, parallel replay & evaluation loading, Run 003 metrics (`0.5000`, `1.0000`, `0.6667`, `0.4000`, `7 / 8`), `EV-08` inspector.
  - `GenerationRunDetailView`: Run 003 `CONFORMANCE_VERIFIED` + 4 tabs, Run 001 `ABSTAINED` (`0 dispatches`), Run 002 `FAILED` (`INVALID_MODEL_OBSERVATION_ID:REQ_02`), zero artifact leakage.
- `src/__tests__/evaluationWorkbench.spec.ts`: **78 / 78 PASSED**
- `src/__tests__/services.spec.ts`: **36 / 36 PASSED**
- `src/__tests__/workspace.spec.ts`: **19 / 19 PASSED**
- `src/__tests__/visualStructure.spec.ts`: **18 / 21 PASSED**
  - Sections 3 (Shell), 5 (Generation Runs & Detail), 6 (Sigma Rules), 7 (Replay & Evaluation), and 8 (Research Trace) all **PASSED**.
  - 3 pre-existing failures in untouched modules: Section 1 (Dashboard progressive disclosure count), Section 2 (Tickets `PageHero`), Section 4 (Authoritative Cases `.cases-layout` & unmocked `e2-research`).

## 3. Backend Integration Pytest Suite
- `tests/integration/test_application_evaluation_boundary.py` + `tests/integration/test_final04c_r2_data_binding.py` + `tests/integration/test_system_capabilities_readiness.py`: **12 / 12 PASSED** (`11.70s`).
