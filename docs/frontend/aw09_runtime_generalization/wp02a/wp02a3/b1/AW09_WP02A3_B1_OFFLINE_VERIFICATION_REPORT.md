# AW09-WP02A.3-B1 — Offline Verification Report

**Document ID:** `AW09_WP02A3_B1_OFFLINE_VERIFICATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`

---

## 1. Isolated Execution Harness & Safety Controls

All post-final-edit test batches executed inside [`run_b1_isolated.py`](file:///C:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b1/run_b1_isolated.py) wrapping the approved `B1-R1` [`isolated_test_runner.py`](file:///C:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py):
- Disposable SQLite DB copy (`APP_DATABASE_URL` in OS temp dir).
- Suppressed `.env` loading (`suite_dotenv_suppressed_count` logged per batch; zero credential reads).
- Non-loopback external network blocking (`suite_blocked_network_attempts = []`).
- Protected-file write guards (`suite_blocked_write_attempts = []` across all 7 final batches).
- Pre- and post-run SHA-256 verification against the `752`-file B1 protected manifest (`752/752` matched on every batch).
- Mandatory pre-flight negative-control self-tests passed (`self_test_passed: true`) on every batch.

---

## 2. Final Post-Edit Test Execution Summary

| Batch | Scope | Exit Code | Result | Duration | Protected Match |
|---|---|---|---|---|---|
| `batch1a_unit_and_core` | `test_security_ticket_ingestion.py`, `test_detection_specification.py`, `test_wp02a2_prompt_exposure_verifier.py`, `test_wp02a1_r2_provenance.py` | `0` | `165 passed` | `3.54s` | `752/752` |
| `batch1b_integration_lineage` | `test_wp02a2_lineage_and_attribution.py`, `test_wp02a1_r2_integration.py`, `test_grounding_contract_adapter.py`, `test_fresh_ticket_workflow.py` | `0` | `20 passed` | `79.71s` | `752/752` |
| `batch3_wp02a3_unit` | `test_wp02a3_grounding_and_observables.py`, `test_wp02a3_runtime_safe_projection.py` | `0` | `11 passed` | `32.28s` | `752/752` |
| `batch4_wp02a3_e2e` | `test_wp02a3_e2e_multi_category_offline.py` (`LIVE_GENERATION`) | `0` | `7 passed` | `18.06s` | `752/752` |
| `batch5_rule_execution` | `test_rule_execution.py` (with `_b1_rule_exec_plugin.py` disposable output dir) | `0` | `49 passed` | `4.85s` | `752/752` |
| `batch6_wp02a1_wp02a2_unit` | `test_wp02a1_*` unit + `test_wp02a2_*` unit | `0` | `31 passed` | `3.42s` | `752/752` |
| `batch7_wp02a1_int_and_workflows` | `test_wp02a1_r1_integration.py`, `test_wp02a1_workflow_and_api_provenance.py`, `test_application_workflows.py`, `test_api_replay.py` | `0` | `35 passed` | `41.01s` | `752/752` |

- **Total passing test executions:** `318` (`0` failures, `0` skipped in final batches).
- **Overlap (`batch1a` & `batch6`):** `11` tests (`test_wp02a2_prompt_exposure_verifier.py` = `5`, `test_wp02a1_r2_provenance.py` = `6`).
- **Unique passing tests:** `307`.
- **Unexecuted repository suites outside targeted scope:** `NOT_EXECUTED` / `NOT_REVERIFIED` (e.g., frontend vitest/build, unrelated API suites).

---

## 3. Six-Category Controlled Offline E2E Matrix (`LIVE_GENERATION`)

Verified using real projected runtime retrieval (`11,321` records), real projected KG (`15,200` nodes, `6,640` edges), `_MultiCategoryControlledProvider`, `ReplayWorkflowService`, and `EvaluationWorkflowService` (`actual_external_dispatch_count = 0`, `external_execution_verified = False`):

| Category | Generation Status | Stage Reached | Spec Validation | Rule Persisted | Replay Status (`Outcome`) | Matches | Evaluation Status |
|---|---|---|---|---|---|---|---|
| `process_creation` | `COMPLETED` | `RULE_READY` | `VERIFIED` | `True` | `PASS` (`PASS`) | `168` (`UNKNOWN`) | `GROUND_TRUTH_UNAVAILABLE` |
| `file_event` | `COMPLETED` | `RULE_READY` | `VERIFIED` | `True` | `PASS` (`PASS`) | `168` (`UNKNOWN`) | `GROUND_TRUTH_UNAVAILABLE` |
| `registry_event` | `COMPLETED` | `RULE_READY` | `VERIFIED` | `True` | `TOOL_ERROR` (`UNSUPPORTED_DATASET`) | `0` | `GROUND_TRUTH_UNAVAILABLE` |
| `dns_query` | `FAILED` | `SPEC_VERIFIED` | `NEEDS_REVISION` | `False` | `None` | `None` | `None` |
| `process_access` | `COMPLETED` | `RULE_READY` | `VERIFIED` | `True` | `TOOL_ERROR` (`UNSUPPORTED_DATASET`) | `0` | `GROUND_TRUTH_UNAVAILABLE` |
| `network_connection` | `COMPLETED` | `RULE_READY` | `VERIFIED` | `True` | `TOOL_ERROR` (`MISSING_DATASET`) | `0` | `GROUND_TRUTH_UNAVAILABLE` |

*Note on `dns_query`:* Because `c2.evil.org` is a synthetic domain absent from the real `11,321`-record runtime evidence catalog, `C10` honestly flagged `NEEDS_REVISION` and refused to force `RULE_READY`.
