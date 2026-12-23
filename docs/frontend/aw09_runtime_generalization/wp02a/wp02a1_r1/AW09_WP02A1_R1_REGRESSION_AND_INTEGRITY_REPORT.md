# AW09-WP02A.1-R1 — Regression Verification & Protected Integrity Report

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**Gate:** `AW09-WP02A.1-R1` (Offline Targeted Correction Closure)  
**Recommended Decision:** `AW09_WP02A1_R1_READY_FOR_REVIEW`

---

## 1. Executive Summary

All targeted `WP02A.1` + `R1` offline tests, core provider/trace/persistence/no-KG regressions, environment-isolated OpenAI-assumed factory/readiness/fail-closed suites, targeted Vitest suites, and the official frontend production build passed with **zero failures** and **zero live external LLM calls** (`actual_external_llm_calls = 0`).

Full socket-blocked repository sweeps (`tests/unit`, `tests/api`, `tests/app`, `tests/integration`, root `tests/test_*.py`) surfaced only **pre-existing** baseline/schema/fixture discrepancies and pre-existing un-isolated writes to `data/app.db` / `outputs/` from legacy tests (`test_fresh_ticket_workflow.py`, `test_rule_execution.py`, `test_rule_evaluation.py`). Both `data/app.db` and `outputs/` were restored cleanly to their AW-08 baseline state and re-verified after restoration (`13/13 PASS`, including `test_protected_database_checksum_unmodified`).

Non-localhost outbound TCP connections were blocked at Python's socket layer during test execution, with one explicit offline loopback fixture (`127.0.0.1`) used solely to exercise the `ACTUAL_EXTERNAL_TRANSPORT` transport branch without touching any live vendor endpoint (`SIMULATED_LOCAL_LOOPBACK_NOT_LIVE_VENDOR`).

---

## 2. Offline Suite Execution Summary

| Scope | Command / Environment | Result | Duration | Exit Code | Evidence Artifact |
| :--- | :--- | :--- | ---: | ---: | :--- |
| **WP02A.1 + R1 Offline Suite** | `.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a1_*.py tests/integration/test_wp02a1_*.py` (non-localhost socket guard active) | **25 passed, 0 failed, 0 skipped** | 24.36s | 0 | `wp02a1_r1_pytest_results.xml` |
| **Core Provider, Trace, Draft & No-KG Regressions** | `test_openai_llm_provider.py`, `test_gemini_stability_integration.py`, `test_controlled_demo_llm_provider.py`, `test_research_trace_builder.py`, `test_llm_draft_persistence.py`, `test_generation_workflow_no_kg_regression.py` | **57 passed, 0 failed** | 19.40s | 0 | `wp02a1_r1_regression_core.xml` |
| **Env-Isolated OpenAI-Assumed Suite** | `LLM_PROVIDER="openai"`, `GEMINI_LIVE_ENABLED="false"` on `test_llm_runtime_factory.py`, `test_system_capabilities_readiness.py`, `test_live_research_fail_closed.py`, `test_live_case_02_smoke.py` | **17 passed, 0 failed** | 16.11s | 0 | `wp02a1_r1_regression_env_isolated.xml` |
| **Frontend Vitest Targeted (5 files, 13 suites)** | `wp02a1Readiness.spec.ts` (4), `aw08C03Research.spec.ts` (14), `systemStatus.spec.ts` (26), `systemStore.spec.ts` (10), `webhooks.spec.ts` (33) | **87 passed, 0 failed** | — | 0 | `wp02a1_r1_vitest_results.json` |
| **Official Frontend Production Build** | `cd frontend; npm run build` (`vue-tsc --noEmit && vite build` + C03 manifest prebuild: `71/72` historical + `1/1` operational delta) | **PASS** | 6.18s | 0 | Build output verified |
| **Full `tests/unit`, `tests/api`, `tests/app`** | `LLM_PROVIDER="openai"`, `GEMINI_LIVE_ENABLED="false"`, non-localhost `socket.socket.connect` blocked | **204 passed, 4 failed, 0 errors** (all 4 pre-existing) | 47.20s | 1 | `wp02a1_r1_full_unit_api_app.xml` |
| **Full `tests/integration`** | `LLM_PROVIDER="openai"`, `GEMINI_LIVE_ENABLED="false"`, non-localhost `socket.socket.connect` blocked | **81 passed, 1 failed, 4 errors** (all pre-existing / side-effect) | 98.87s | 1 | `wp02a1_r1_full_integration.xml` |
| **Full Root `tests/test_*.py`** | `LLM_PROVIDER="openai"`, non-localhost `socket.socket.connect` blocked | **827 passed, 1 xfailed, 12 failed** (all 12 pre-existing) | 150.62s | 1 | `wp02a1_r1_full_root_tests.xml` |
| **Post-Restore DB & Provenance Re-Verification** | `test_stage8_provenance_and_field_grounding.py`, `test_research_trace_builder.py`, `test_llm_draft_persistence.py`, `test_generation_workflow_no_kg_regression.py` | **13 passed, 0 failed** | 19.89s | 0 | Executed after `data/app.db` & `outputs/` restore |

> **Scope Note:** `tests/experiments/` was **not** executed during `AW09-WP02A.1-R1`, and no claims are made regarding experimental batch scripts or live vendor API connectivity.

---

## 3. Classification of Pre-Existing Regression Findings

None of the failures or errors observed in the full socket-blocked sweeps (`tests/unit`, `tests/api`, `tests/app`, `tests/integration`, root `tests/test_*.py`) were caused by `WP02A.1` or `WP02A.1-R1`:

1. **`tests/unit tests/api tests/app` (4 failures):**
   - `test_aw07_v02_c01_focused_provenance.py::test_source_manifest_and_event_ledger_hash_consistency` (1 failure): Pre-existing `Phase5Evaluation.vue` hash mismatch predating `WP02A.1-R1`.
   - `tests/api/test_api_phase4_evidence.py` (3 failures): Legacy Stage 9 schema assertions predating current contract.

2. **`tests/integration` (1 failure, 4 errors):**
   - `test_app2_stability_regression.py` (4 errors): Missing `client` pytest fixture under `tests/integration` conftest when executed as part of the full integration directory sweep.
   - `test_stage8_provenance_and_field_grounding.py::test_protected_database_checksum_unmodified` (1 failure during sweep): Caused mid-run by pre-existing un-isolated `tests/integration/test_fresh_ticket_workflow.py` inserting `TICKET-ST1-PERSIST-7c7f244c` directly into `data/app.db`. After restoring `data/app.db`, re-running `test_stage8_provenance_and_field_grounding.py` alongside core provenance/workflow regressions passed (`13 passed, 0 failed`).

3. **Root `tests/test_*.py` (12 failures, 1 xfailed):**
   - `test_app44b_scientific_validity.py` and `test_app44c_llm_validator_explainability.py` (2 failures): Legacy DB SHA-256 checks expecting historical baseline `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`.
   - `test_application_workflows.py` (8 failures): Stage 4 `RETRIEVAL_EXECUTION_FAILED` on legacy `ExactMatchRetriever`.
   - `test_exp_b_hardened_runner.py` (1 failure): Expected `VALIDATOR_REJECTED` vs `PYSIGMA_VALIDATION_FAILED`.
   - `test_rule_validation.py` (1 failure): Exact float equality assertion on `timing_breakdown_ms`.

---

## 4. Database, Outputs & Workspace Integrity

### 4.1 Protected Database Reconciliation & Restoration (`data/app.db`)

- `tests/integration/test_stage8_provenance_and_field_grounding.py` enforces `PROTECTED_DB_SHA256 = "a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5"` on `data/app.db` (reconciled against `wp02a0_after_fingerprints.json`; historical pre-staging artifact `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` is preserved in `db_investigation/app_matching_baseline_10555ae7.db`).
- Following the mutation by `tests/integration/test_fresh_ticket_workflow.py`, `data/app.db` was restored from the identical AW-08 baseline copy `data/staging/prospective_staging_exp-prosp-01.db` (`sha256 = a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`) and verified cleanly via `test_protected_database_checksum_unmodified` (`PASS`).

### 4.2 Historical `outputs/` Restoration

- Nine files under `outputs/rule_evaluation/` and `outputs/rule_execution/` that were overwritten by pre-existing `tests/test_rule_execution.py` and `tests/test_rule_evaluation.py` were restored via `git restore` so the preserved historical outputs directory remains clean.

### 4.3 Repository Diff Audit (`wp02a1_r1_diff_audit.json`)

| Metric | Count |
| :--- | ---: |
| Before tracked file count | 1,022 |
| After tracked file count | 1,025 |
| Authorized modified files | 16 |
| Authorized new files | 3 |
| Unexpected modified files | 0 |
| Missing files | 0 |

Zero schema migrations, zero synthetic provenance backfills, zero frontend UI view modifications, and zero modifications to preserved historical bundles (`AW09-WP01`, `WP02A.0`, `wp02a1/`, `APP-4.4D`, `APP-4.4C-SUP`, `AW-08`, `ThesisTemplate (2).docx`) were introduced.
