# AW09-WP02A.4-B2 — Strict Schema V2 Test Execution Evidence

**Exact Command:**
```powershell
.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_strict_schema_v2.py tests/unit/test_wp02a4_b2_strict_schema_v1.py tests/unit/test_wp02a4_b1_groq_and_transport.py tests/unit/test_wp02a4_b2_groq_error_observability.py tests/unit/test_wp02a4_b2_single_dispatch_diagnostic.py -v
```

**Summary:**
- **Collected Unique Tests:** `46` (`7` in `test_wp02a4_b2_strict_schema_v2.py` + `20` in `test_wp02a4_b2_strict_schema_v1.py` + `7` in `test_wp02a4_b1_groq_and_transport.py` + `7` in `test_wp02a4_b2_groq_error_observability.py` + `5` in `test_wp02a4_b2_single_dispatch_diagnostic.py`)
- **Passed:** `46`
- **Failed:** `0`
- **Skipped:** `0`
- **Warnings:** `0`
- **Elapsed Time:** `95.80s` (`0:01:35`)
- **External Dispatches:** `0`

## V2 Test Node IDs (`7/7 PASSED`)
1. `tests/unit/test_wp02a4_b2_strict_schema_v2.py::test_01_02_reproduce_v1_incompatibility_and_enumerate_all_four_overlaps` — `PASSED`
2. `tests/unit/test_wp02a4_b2_strict_schema_v2.py::test_03_v2_removes_only_redundant_integer_and_leaves_zero_overlaps` — `PASSED`
3. `tests/unit/test_wp02a4_b2_strict_schema_v2.py::test_04_05_preserves_integer_only_constrained_numeric_and_oneof` — `PASSED`
4. `tests/unit/test_wp02a4_b2_strict_schema_v2.py::test_06_07_semantic_equivalence_jsonschema_and_unchanged_pydantic` — `PASSED`
5. `tests/unit/test_wp02a4_b2_strict_schema_v2.py::test_08_09_10_11_v1_reproducibility_v2_deterministic_distinct_fp_and_request_construction` — `PASSED`
6. `tests/unit/test_wp02a4_b2_strict_schema_v2.py::test_12_13_14_v2_runner_positive_negative_semantic_and_provider_rejection` — `PASSED`
7. `tests/unit/test_wp02a4_b2_strict_schema_v2.py::test_15_16_17_18_v2_preflight_six_file_history_and_protected_integrity` — `PASSED`

*(All `39/39` regression tests across V1, B1, error observability, and single-dispatch diagnostic also `PASSED` in the same run.)*
