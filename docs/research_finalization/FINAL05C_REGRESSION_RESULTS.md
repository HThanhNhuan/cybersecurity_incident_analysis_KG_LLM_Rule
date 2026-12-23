# SIGMAGEN — FINAL-05C: Regression & Invariance Results

## 1. Backend Regression Suite (`pytest`)
Command:
```powershell
.\.venv\Scripts\python.exe -m pytest tests/integration/test_system_capabilities_readiness.py tests/integration/test_application_evaluation_boundary.py tests/integration/test_final04c_r2_data_binding.py tests/test_app44d_mde_mapping.py tests/unit/test_wp02a3_runtime_safe_projection.py tests/unit/test_wp02a4_b0_preflight.py tests/unit/test_wp02a4_b1_preflight_closures.py -v --tb=short
```
Result: **`37 passed, 1 warning in 47.57s`** (`0` failures, `0` skipped).
- `test_system_capabilities_readiness.py`: `7/7 passed` (after explicit `OLLAMA_LIVE_ENABLED=false`, `GEMINI_LIVE_ENABLED=false`, `CONTROLLED_LLM_ENABLED=false` isolation in env-sensitive tests).
- `test_application_evaluation_boundary.py`: `2/2 passed`
- `test_final04c_r2_data_binding.py`: `3/3 passed`
- `test_app44d_mde_mapping.py`: `7/7 passed`
- `test_wp02a3_runtime_safe_projection.py`: `5/5 passed`
- `test_wp02a4_b0_preflight.py`: `5/5 passed`
- `test_wp02a4_b1_preflight_closures.py`: `8/8 passed`

---

## 2. Frontend Test, TypeScript & Direct Build Verification
- **Scoped Vitest (`frontend/vite.config.ts` excluding `UImau/**` and `BEFE/**`):**
  - Command: `cd frontend; npm test -- src/__tests__/evaluationWorkbench.spec.ts src/__tests__/services.spec.ts`
  - Result: **`Test Files 2 passed (2)`**, **`Tests 114 passed (114)`** (`services.spec.ts`: 36, `evaluationWorkbench.spec.ts`: 78).
- **TypeScript Typecheck:**
  - Command: `cd frontend; npx vue-tsc --noEmit` -> **`exit 0`**
- **Direct Vite Build:**
  - Command: `cd frontend; npx vite build` -> **`exit 0`** (`1906` modules transformed, built in `7.41s`).
- **Official Prebuild Gate (`npm run prebuild`):** **BLOCKED** on `ISS-009` (`app44d_mde_mapping.py`), unbypassed.

---

## 3. Checkpoint C5 — Database & Artifact Invariance (`data/app_ollama_smoke.db`)
- `security_tickets`: `6`
- `generation_runs`: `6`
- `sigma_rules`: `4`
- `validation_runs`: `4`
- `evaluation_runs`: `4`
- `replay_runs`: `3`
- Run 003 Rule (`dba23720-bc8b-4679-bfb4-e5905f314087`) SHA-256: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944`
- Evaluation Artifact (`outputs/application_evaluations/b16c392e-b54a-4709-ba1e-cdbce02d89d9/evaluation_result.json`) SHA-256: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`
- Stored Evaluation Metrics: `TP=2, FP=2, TN=3, FN=0, UNKNOWN/INDETERMINATE=1`, `Precision=0.5`, `Recall=1.0`, `F1=0.666667`, `FPR=0.4`, determinate coverage `7/8`.
