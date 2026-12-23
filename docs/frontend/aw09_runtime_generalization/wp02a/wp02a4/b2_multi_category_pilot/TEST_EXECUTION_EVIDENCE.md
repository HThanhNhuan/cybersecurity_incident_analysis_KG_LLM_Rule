# AW09-WP02A.4-B2 — Multi-Category Pilot Offline Test Execution Evidence

## 1. Offline Preflight Execution

Command:
`.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_multi_category_pilot/run_multi_category_pilot.py --preflight-only`

Observed Results (`OFFLINE_PREFLIGHT_RESULT.json`, `CASE_GROUNDING_PREFLIGHT.json`, `REQUEST_FINGERPRINT_MANIFEST.json`):
- `configured_readiness`: `true`
- `verified_external_execution`: `false`
- `external_llm_calls`: `0`
- `credential_access`: `0`, `env_accessed`: `false`
- `allow_live_groq_network`: `false`
- `historical_and_production_db_writes`: `0`
- `budget_reservations`: `{"total": 0, "primary": 0, "repair": 0, "retry": 0}`
- `protected_artifacts`: `911/911` (`ok: true`)
- `historical_evidence`: `10/10` (`ok: true`)
- `case_count`: `7` (`P01`–`P06` grounded, `N01` blocked before dispatch with `APPLICATION_INTEGRATION_BLOCKER`)
- `fingerprints_locked_count`: `6`

## 2. Offline Mock Verification Suite

Command:
`.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_multi_category_pilot.py -v`

Observed Results (`MOCK_EXECUTION_TEST_RESULTS.json`):
- **6 passed, 0 failed** (`exit code 0`, `53.46s`).
- Verified: preflight fingerprint lock + `N01` zero-dispatch gate; valid mock compilation without claiming external execution; schema-invalid JSON, HTTP 400, and timeout handling; deterministic `C7` repair vs. ambiguous `C6` refusal and compiler gate enforcement; fingerprint mismatch, model mismatch, and missing provenance handling; and `SharedPilotBudgetGuard` exhaustion blocking.

## 3. Pre-Existing Baseline Exception Note

The unrelated historical DB SHA-256 mismatch (`tests/test_app44c_llm_validator_explainability.py::test_persisted_evaluation_artifact_completeness_and_ten_cases`: observed `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5` vs expected `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`) remains documented without modifying the database or expected hash.
