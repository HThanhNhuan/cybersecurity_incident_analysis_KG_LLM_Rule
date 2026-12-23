# AW09-WP02A.4-B1-R1 — Offline Verification and Protected Integrity Report

**Isolation Runner:** `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b1_r1/run_b1_r1_isolated.py` (disposable SQLite DB, disposable outputs, `.env` suppressed, non-loopback network blocked).
**External LLM Calls Executed:** `0`

## 1. Executed Disjoint Offline Batches

| Batch | Test Files | Passed | Failed | Skipped | Protected Manifest | Blocked Write/Net |
|---|---|---:|---:|---:|---|---|
| **B1-R1 New & Preflight** (`b1_r1_new_tests.json`) | `test_wp02a4_b1_r1_corrections.py`, `test_wp02a4_b1_preflight_closures.py`, `test_wp02a4_b1_groq_and_transport.py`, `test_wp02a4_b0_preflight.py` | 26 | 0 | 0 | 858/858 | `[]` / `[]` |
| **Batch A** (`b1_r1_regression_batch_a.json`) | 12 WP02A.1 / Provider / Capabilities / System test files | 79 | 0 | 0 | 858/858 | `[]` / `[]` |
| **Batch B** (`b1_r1_regression_batch_b.json`) | 12 WP02A.2 / WP02A.3 / Grounding / MDE / Ingestion test files | 217 | 0 | 0 | 858/858 | `[]` / `[]` |
| **Total Unique Executions** | **28 test files** | **322** | **0** | **0** | **858/858** | **`[]` / `[]`** |

## 2. Protected Integrity & `.env` Handling Accuracy (`B1-F07`)

- **Integrity Hashing Only:** `.env` is included in `wp02a4_b1_r1_protected_before.json` and `wp02a4_b1_r1_protected_after.json` (`858/858` matched, `modified: []`, `missing: []`, `ok: true`) via raw byte SHA-256 hashing without parsing or printing its contents.
- **Runtime `dotenv` Suppression:** During isolated test execution, `run_b1_r1_isolated.py` suppresses `dotenv` loading (`suite_dotenv_suppressed_count` = 3/4/3 across batches) and uses synthetic test credentials (`gsk_test_...`) exclusively.
- **Unexecuted Scope:** Unrelated frontend/UI tests and non-listed legacy suites were not executed in B1-R1 (no frontend files were modified).
