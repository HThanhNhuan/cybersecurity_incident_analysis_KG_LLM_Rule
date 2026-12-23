# AW09-WP02A.4-B2 — Final Safety Gate Test Execution Evidence

## 1. Combined 6-Suite Regression Run (Unique Tests)

Command:
`.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_multi_category_pilot.py tests/unit/test_wp02a4_b2_condition_contract_alignment.py tests/unit/test_wp02a4_b2_strict_schema_v1.py tests/unit/test_wp02a4_b2_strict_schema_v2.py tests/unit/test_wp02a4_b2_strict_schema_v3.py tests/unit/test_wp02a4_b2_v3_offline_revision.py -q`

- **Collected**: `75` unique test items
- **Passed**: `75`
- **Failed**: `0`
- **Skipped**: `0`
- **Duration**: `159.84s` (`0:02:39`)
- **Exit Code**: `0`

## 2. Targeted Multi-Category Pilot Safety Suite (Subset Included Above)

Command:
`.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a4_b2_multi_category_pilot.py -v`

- **Collected / Passed**: `9/9` (`65.92s`, `exit code 0`, recorded in `MOCK_EXECUTION_TEST_RESULTS.json`).
