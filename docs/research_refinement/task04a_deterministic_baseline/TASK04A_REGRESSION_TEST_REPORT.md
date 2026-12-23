# Task 04A Regression Test Report

## 1. Test Suite
- File: `tests/unit/test_task04a_deterministic_baseline.py`
- Raw output log: `docs/research_refinement/task04a_deterministic_baseline/raw_pytest_output.txt`
- Execution command: `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task04a_deterministic_baseline.py -v`

## 2. Results Summary
- **Collected:** 6 test functions (covering all 12 Section 9 unit-test scenarios)
- **Passed:** 6 / 6 (`6 passed in 2.27s`)
- **Failed:** 0
- **Skipped:** 0

## 3. Verified Scenarios
1. `test_global_conjunction_and_repeatability`: Deterministic repeatability across repeated runs, `SUCCEEDED` downstream compilation + pySigma validation, and exact `[['C01', 'C02']]` conjunction.
2. `test_alternative_claims_and_mixed_and_or_not_collapsed_to_single_and`: Preserves `ALTERNATIVE_GROUP` disjunction as 2 DNF branches (`predicate_groups` length = 2) rather than collapsing into a single `AND`.
3. `test_multi_observation_and_duplicate_predicates`: Multi-observation DNF branch synthesis + Boolean-accurate objective synthesis across observations (`common_keys` intersection on normalized `(field, token)`).
4. `test_registry_parent_path_and_file_telemetry`: Explicit `reduced_scope_explicit = True` on registry parent-path scope and valid compilation on `file_event` telemetry.
5. `test_unsupported_mandatory_and_negative_control_abstain`: Clean deterministic abstention (`abstain=True`, `ABSTAINED`) on unsupported mandatory `Image`-only candidates and empty-hypothesis negative controls.
6. `test_no_llm_or_evaluation_label_access_in_selector_source`: Static source audit confirming `backend/services/task04a_deterministic_selector.py` contains no references to `BAL_GT_PATH`, `evaluation_events`, `replay_task03_rule`, or `_call_ollama_once`.
