# AW09-WP02A.4-B2 — Final Closure Test Execution Evidence

## 1. Final 12-Suite Offline Regression Run (Unique Tests)

Command:
`.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_condition_contract_alignment.py tests/unit/test_wp02a4_b2_strict_schema_v1.py tests/unit/test_wp02a4_b2_strict_schema_v2.py tests/unit/test_wp02a4_b2_strict_schema_v3.py tests/unit/test_wp02a4_b2_v3_offline_revision.py tests/test_detection_specification.py tests/test_rule_generation.py tests/test_app44c_llm_validator_explainability.py tests/test_app44c_sup_revision_orchestrator.py tests/test_app44c_sup_revision_safety.py tests/test_app44c_sup_grounding_regressions.py tests/test_app44d_spec_sigma_consistency.py --tb=short -q`

- **Collected**: `224` unique test items
- **Passed**: `223`
- **Failed**: `1` (pre-existing `tests/test_app44c_llm_validator_explainability.py::test_persisted_evaluation_artifact_completeness_and_ten_cases`, SHA-256 `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5` vs expected `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`)
- **Skipped**: `0`
- **Duration**: `112.14s` (`0:01:52`)
- **Exit Code**: `1` (solely due to the pre-existing DB SHA-256 mismatch)

## 2. Targeted Authoritative Six-Category Run (Repeated Subset)

Command:
`pytest.main(['tests/unit/test_wp02a4_b2_condition_contract_alignment.py', '-k', 'test_14_multi_category_telemetry_condition_contract', '-q'])`

- **Collected / Selected**: `6` (from `33` in `test_wp02a4_b2_condition_contract_alignment.py`, `27` deselected)
- **Passed**: `6/6` (`process_creation`, `network_connection`, `file_event`, `registry_event`, `dns_query`, `process_access`)
- **Duration**: `0.13s`
- **Exit Code**: `0`

## 3. P01 Offline Aligned Replay Run

Command:
`.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_condition_contract_alignment/run_condition_contract_alignment.py`

- **Result**: `baseline_status=NEEDS_REVISION` (`C6=FAIL`, `C7=FAIL`), `post_status=NEEDS_REVISION` (`C7=PASS`, `C6=FAIL`), `unrepairable=["CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE"]`, `validator_compiler_agreed_reject=true`, `exit code=0`.

## 4. Isolation & Integrity Guarantees

- External LLM calls: `0`
- Credential / `.env` access: `0`
- Historical & production DB writes: `0` (staging writes isolated to temporary directories)
- Scientific cohort eligible: `false`
- Additional live authorization: `NOT_GRANTED`
