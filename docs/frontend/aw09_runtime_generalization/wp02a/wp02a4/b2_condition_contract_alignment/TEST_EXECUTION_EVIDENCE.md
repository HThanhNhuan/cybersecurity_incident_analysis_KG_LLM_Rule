# AW09-WP02A.4-B2 — Test Execution Evidence

## 1. New 14-Case Multi-Category Offline Regression Suite

Command:
`.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_condition_contract_alignment.py -v`

Result: **19 passed, 0 failed** (14 cases, with Case 14 parametrized across 6 telemetry categories: `process_creation`, `network_connection`, `dns_query`, `file_event`, `registry_event`, `authentication`).
Recorded in `MULTI_CASE_OFFLINE_REGRESSION_RESULTS.json`.

## 2. P01 V3 External Draft Offline Replay

Command:
`.\.venv\Scripts\python.exe docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b2_condition_contract_alignment/run_condition_contract_alignment.py`

Result (`P01_OFFLINE_REGRESSION_RESULT.json`):
- `allow_groq_https`: `false`, `external_llm_calls`: `0`, `env_accessed`: `false`
- `baseline_under_aligned_contract`: `NEEDS_REVISION` (`C6=FAIL`, `C7=FAIL`)
- `bounded_revision_r1`: `stop_reason=MAX_ATTEMPTS_REACHED`, `final_status=NEEDS_REVISION`, `unrepairable=["CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE"]` (and `T1059.001` dropped via `C7`)
- `post_revision_under_aligned_contract`: `NEEDS_REVISION` (`C7=PASS`, `C6=FAIL`)
- `validator_compiler_agreed_reject`: `true`

## 3. Existing Regression Suites Run

Command:
`.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_condition_contract_alignment.py tests/unit/test_wp02a4_b2_strict_schema_v1.py tests/unit/test_wp02a4_b2_strict_schema_v2.py tests/unit/test_wp02a4_b2_strict_schema_v3.py tests/unit/test_wp02a4_b2_v3_offline_revision.py tests/test_detection_specification.py tests/test_rule_generation.py tests/test_app44c_llm_validator_explainability.py tests/test_app44c_sup_revision_orchestrator.py tests/test_app44c_sup_revision_safety.py tests/test_app44c_sup_grounding_regressions.py tests/test_app44d_spec_sigma_consistency.py --tb=short -q`

Result: **193 passed, 16 failed** (`exit code 1`). Every failure is accounted for below without modifying frozen artifacts:

1. **Strict Schema V1 / V2 / V3 Fingerprint-Pinned Tests (13 failures)**:
   - `test_wp02a4_b2_strict_schema_v1.py` (7): `test_t08`, `test_t10`, `test_t12`, `test_t13`, `test_t14`, `test_t15`, `test_t16`
   - `test_wp02a4_b2_strict_schema_v2.py` (3): `test_08_09_10_11`, `test_12_13_14`, `test_15_16_17_18`
   - `test_wp02a4_b2_strict_schema_v3.py` (3): `test_04_05_06`, `test_07_08_09`, `test_10_11_12`
   - **Cause**: Adding Rule 7 (`Condition Expression Contract`) and updating the `"condition"` placeholder in `backend/detection_spec/prompt_builder.py` intentionally changes the rendered prompt and therefore changes the canonical request fingerprint relative to the historical frozen V1/V2/V3 fingerprints (`d5bfa091...`, `48d1e44d...`, `50e57449...`). Those runners fail closed at pre-dispatch (`PROVIDER_PRE_DISPATCH_ABORTED`) as designed.
2. **Frozen V3 Offline Revision Baseline Parity Test (1 failure)**:
   - `test_wp02a4_b2_v3_offline_revision.py::test_02_to_10_offline_revision_pipeline_reconstruction_validation_and_downstream`
   - **Cause**: `assert base["matches_historical_messages"] is True` failed because the aligned `C6` validator now surfaces the `"selection"` condition-identifier error alongside `C7`, whereas historical Stage 9 ran under the unaligned `C6` validator.
3. **Existing Test Relying on Unaligned `C6` Behavior (1 failure)**:
   - `tests/test_detection_specification.py::test_source_context_overlap_with_indicator_evidence_allowed`
   - **Cause**: The test appends `"sel_overlap_url"` to `draft["selection_conditions"]` without adding `"sel_overlap_url"` to `draft["condition"]`; the aligned `C6` validator now rejects this omitted predicate (`DROPPED_PREDICATE`).
4. **Pre-existing Baseline SHA-256 Mismatch (1 failure)**:
   - `tests/test_app44c_llm_validator_explainability.py::test_persisted_evaluation_artifact_completeness_and_ten_cases`
   - **Cause**: Pre-existing `EXPECTED_DB_SHA256` mismatch (`a2d15ee0...` vs `10555ae7...`) present prior to any edits in this work package.
