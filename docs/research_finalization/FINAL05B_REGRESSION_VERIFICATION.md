# SIGMAGEN — FINAL-05B: Regression & Data Integrity Verification

## 1. Automated Verification Results (Post-Implementation)
- **Backend Integration Tests (`pytest`):**
  - Command: `.\.venv\Scripts\python.exe -m pytest tests/integration/test_application_evaluation_boundary.py tests/integration/test_final04c_r2_data_binding.py -v --tb=short`
  - Result: **`5 passed, 1 warning in 2.31s`**
  - Coverage: `GET /api/v1/evaluation-datasets` (no filesystem paths), `POST /api/v1/rules/{rule_id}/evaluation-runs` with `dataset_id`/`dataset_version`, top-level `dataset_name == "app_eval_smoke003_hidden_window_v1@1.0.0"`, `TP=2, FP=2, TN=3, FN=0`, `EV-08` `UNKNOWN`/`INDETERMINATE`, rejection of path traversal / unknown dataset / incompatible logsource, and Run A/B E2 investigation isolation.
  - Note: Running `tests/integration/test_system_capabilities_readiness.py` in the active shell showed `2 failed` (`test_capabilities_llm_flag_disabled_reports_disabled`, `test_capabilities_live_generation_remains_limited_unless_all_ready`) due to `OLLAMA_LIVE_ENABLED=true` being set in the session environment; all `5` other tests in that file passed.
- **Frontend Unit Tests (`vitest`):**
  - Command: `cd frontend; npx vitest run --dir src src/__tests__/evaluationWorkbench.spec.ts src/__tests__/services.spec.ts`
  - Result: **`114 passed (114)`** across `2` test files (`services.spec.ts`: `36 passed`, `evaluationWorkbench.spec.ts`: `78 passed`).
  - Note: Duplicate backup directories `frontend/UImau/` and `frontend/BEFE/` still contain unpatched pre-B1 test mocks.
- **Frontend TypeScript Check & Direct Vite Build:**
  - `cd frontend; npx vue-tsc --noEmit` -> **Passed (`exit 0`)**
  - `cd frontend; npx vite build` -> **Passed (`exit 0`, built in `5.74s`)**
- **Official Prebuild Gate (`npm run prebuild`):**
  - Remains **BLOCKED** by `ISS-009` (`backend/rule_execution/app44d_mde_mapping.py` hash mismatch), unbypassed and untouched.

---

## 2. Database & Artifact Invariance (`data/app_ollama_smoke.db`)
All counts and hashes remained **100% identical** before and after FINAL-05B implementation:
- `security_tickets`: `6` → `6`
- `generation_runs`: `6` → `6`
- `sigma_rules`: `4` → `4`
- `validation_runs`: `4` → `4`
- `evaluation_runs`: `4` → `4`
- `replay_runs`: `3` → `3`
- `outputs/application_evaluations/b16c392e-b54a-4709-ba1e-cdbce02d89d9/evaluation_result.json` SHA-256: `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb` → `41b2b8fd384a1455537e41a29d82d85c7fc91273484eba2070d2507e8e07c4bb`

Read-only runtime API checks (`http://127.0.0.1:8000`):
- **Run 001** (`073637e9-2101-4f85-9e0c-ca8957be994c`): `status=ABSTAINED`, `rule_id=None`, `eval_status=NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE`
- **Run 002** (`79dea520-7115-4e02-bf46-dd8107e354ed`): `status=FAILED`, `rule_id=None`, `eval_status=NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE`
- **Run 003** (`4b388066-3ed8-4ed0-8f16-5f69cc3bb568`): `status=COMPLETED`, `rule_id=dba23720-bc8b-4679-bfb4-e5905f314087`, `eval_status=EVALUATED`

---

## 3. Service Restart Requirement & Pending Browser Acceptance
- **FastAPI Restart Required:** `http://127.0.0.1:8000` must be restarted to load the updated `GET /api/v1/evaluation-datasets`, `EvaluationRunDTO`/`Response` (`dataset_name`), `DashboardQueryService` live metrics, and dynamic `APP_CHECKPOINT`.
- **Browser Acceptance Pending:** Live browser visual and interactive verification remains **pending** because `chrome_devtools` MCP remote debugging was unavailable in this session.
