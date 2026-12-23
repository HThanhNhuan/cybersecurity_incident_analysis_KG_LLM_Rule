# SIGMAGEN — FINAL-05C: System Acceptance Report

**Final Status:** `FINAL05C_PARTIAL_WITH_INTEGRITY_BLOCKER`  
**Runtime Classification:** Development-runtime verified with an unresolved official build integrity blocker (`ISS-009` / `APP-4.4D`) and pending live browser visual acceptance (`chrome_devtools` MCP unavailable).  
**Runtime Database:** `data/app_ollama_smoke.db`  
**Research Decision Preserved:** `RETAIN_E2_WITH_EXPLICIT_LIMITS`  
**Additional Real LLM Inference / Generation Runs / Live Evaluations:** `0`

---

## 1. Checkpoint C1 — Fresh Runtime Verification (`http://127.0.0.1:8000`)
All read-only endpoints on the restarted FastAPI process returned live, consistent data from `data/app_ollama_smoke.db`:
- `GET /api/v1/evaluation-datasets`: returned `app_eval_smoke003_hidden_window_v1` (`version: 1.0.0`, `status: APPROVED`, `benchmark_type: SYNTHETIC_APPLICATION_APPROVED`, `required_fields: ["Image", "CommandLine"]`, `event_counts: {total: 8, positive: 2, negative: 5, unknown: 1, determinate: 7}`), with zero filesystem paths exposed.
- `GET /api/v1/dashboard/summary`: returned live operational counts (`ticket_count: 6`, `generation_run_count: 6`, `completed_generation_count: 4`, `failed_generation_count: 1`, `abstained_generation_count: 1`, `running_generation_count: 0`, `rule_count: 4`, `active_rule_count: 4`, `frozen_case_count: 3`), `ticket_severity_counts: {critical: 0, high: 5, medium: 1, low: 0}`, `rule_status_counts: {active: 4, draft: 0, invalid: 0, validated: 4}`, and `operational_conformance: {numerator: 4, denominator: 4, rate: 1.0}`. *(Minor note: frozen `sigma_conformance` `pysigma_parse_rate`/`json_schema_valid_rate` returned `null` because `outputs/rule_validation/summary.json` names those keys `external_parse_pass_rate` and `schema_validation_pass_rate`.)*
- `GET /api/v1/evaluation-runs/b16c392e-b54a-4709-ba1e-cdbce02d89d9`: returned `evaluation_status: EVALUATED`, `ground_truth_status: AVAILABLE`, `benchmark_type: SYNTHETIC_APPLICATION_APPROVED`, `leakage_status: CLEAN`, `dataset_id: app_eval_smoke003_hidden_window_v1`, `dataset_version: 1.0.0`, `dataset_name: app_eval_smoke003_hidden_window_v1@1.0.0`, `tp=2, fp=2, tn=3, fn=0`, `precision=0.5, recall=1.0, f1_score=0.666667, false_positive_rate=0.4`.
- `GET /api/v1/health`: `status: HEALTHY`, `research_checkpoint: f38dd00`, `app_checkpoint: ab0e297`, `database: CONNECTED`, `frozen_demo_available: true`.
- `GET /api/v1/capabilities`: live provider config accurately reported (`components.webhooks: DISABLED`, `live_generation.execution_policy: auto`, `external_execution_verified: false`).
- **Run 001–003 Investigation Endpoints:**
  - Run 001 (`073637e9-2101-4f85-9e0c-ca8957be994c`): `ABSTAINED`, `rule_id: None`, `evaluation_status: NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE`
  - Run 002 (`79dea520-7115-4e02-bf46-dd8107e354ed`): `FAILED`, `rule_id: None`, `evaluation_status: NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE`
  - Run 003 (`4b388066-3ed8-4ed0-8f16-5f69cc3bb568`): `COMPLETED`, `rule_id: dba23720-bc8b-4679-bfb4-e5905f314087`, `evaluation_status: EVALUATED`

---

## 2. Summary of Checkpoints C2–C5
- **C2 (Test Reconciliation):** Isolated `tests/integration/test_system_capabilities_readiness.py` from inherited `OLLAMA_LIVE_ENABLED=true` and scoped `frontend/vite.config.ts` Vitest discovery to `src/` (excluding `UImau/**` and `BEFE/**` without deleting them). Backend suite (`37 passed`), Vitest (`114 passed`), `vue-tsc --noEmit` (`exit 0`), and `vite build` (`exit 0`, `7.41s`) all passed.
- **C3 (APP-4.4D Reconciliation):** **BLOCKED (`ISS-009`).** The exact `1682`-byte `fcbff100...` historical `app44d_mde_mapping.py` was not found in git history or workspace backups (earliest snapshot is `13568` bytes). Per C3-B condition #1, `APP44D_EVOLUTION_DELTA_LEDGER.json` was NOT modified and `ISS-009` remains `BLOCKED`.
- **C4 (Browser Acceptance):** Pending live browser execution (`chrome_devtools` MCP unavailable); manual acceptance checklist provided in `FINAL05C_MANUAL_BROWSER_CHECKLIST.md`.
- **C5 (Scientific & Application Invariance):** Verified exact DB counts (`6, 6, 4, 4, 4, 3`), Run 003 rule SHA-256 (`9da71c40...`), evaluation artifact SHA-256 (`41b2b8fd...`), and unchanged evaluation metrics (`TP=2, FP=2, TN=3, FN=0`, `Precision=0.5, Recall=1.0, F1=0.666667, FPR=0.4`, determinate coverage `7/8`).

---

## 3. Modified Files in FINAL-05C
- `tests/integration/test_system_capabilities_readiness.py` (explicitly disable non-tested provider env vars in isolated tests)
- `frontend/vite.config.ts` (scope Vitest `include`/`exclude` to `src/` and exclude `UImau/**`, `BEFE/**`)
