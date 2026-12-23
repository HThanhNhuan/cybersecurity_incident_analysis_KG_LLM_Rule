# AW09-WP02A.3-B1 — Regression and Integrity Report

**Document ID:** `AW09_WP02A3_B1_REGRESSION_AND_INTEGRITY_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`

---

## 1. Protected Manifest Integrity & B0/B1 Reconciliation (`B1-F06`)

- **B1 Protected Manifest (`752` files):** `752/752` matched (`modified = []`, `missing = []`), `data/app.db` SHA-256 = `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`, `wp02a3/b0/**` (`21` files) completely unchanged.
- **Reconciliation against B0 Manifest (`1,511` files):**
  - **Common protected files:** `730` (`100%` unchanged).
  - **B0-only paths (`781` files):** `frontend (270)`, `backend (269)`, `scripts (131)`, `tests (111)`. Across all `781` B0-only paths, exactly `16` files changed in B1 (`14` allowlisted `backend/` files + `2` existing test files); the remaining `765` B0-only files are `100%` unchanged.
  - **B1-only paths (`22` files):** `21` frozen `wp02a3/b0/**` deliverables + `.env` (`1` credential file, never read or exposed).
  - **Missing paths:** `0`.

---

## 2. Initial Blocked/Failed Runs & Resolution Log (`B1-F07`)

1. **Batch 1 (`test_db_session` fixture error, 10 errors):** Mixing root `tests/test_security_ticket_ingestion.py` with `tests/integration/...` prevented pytest from discovering `tests/integration/conftest.py::test_db_session`. Resolved by running `tests/integration/` in its own dedicated batch (`batch1b_integration_lineage`, `20 passed`) without modifying production logic.
2. **Batch 2 (`7 failed` in `tests/test_rule_execution.py`):** `ReplayRunner.execute_all()` wrote to protected `outputs/rule_execution/` and was blocked by the `B1-R1` write guard. Resolved via ephemeral pytest plugin [`_b1_rule_exec_plugin.py`](file:///C:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b1/_b1_rule_exec_plugin.py) redirecting `ReplayRunner` output dirs to a temp folder while keeping `outputs/**` write-protected (`batch5_rule_execution`, `49 passed`).
3. **Batch 6 (`2 failed` loopback `httpx` tests):** OS `HTTP_PROXY=http://127.0.0.1:24223` intercepted `127.0.0.1` test server calls (`Direct IP access is not allowed`). Resolved via `NO_PROXY=127.0.0.1,localhost` (`batch6`, `31 passed`).

---

## 3. Existing Test Modifications Audit (`B1-F08`)

Only two existing test files were modified:
1. [`tests/test_detection_specification.py`](file:///C:/CT502H/thesis-cti/tests/test_detection_specification.py) (`test_operator_value_exists_boolean_semantics`):
   - *Original assertion:* Allowed `SelectionOperator.EXISTS` (`VERIFIED`).
   - *Revised assertion:* Expects `NEEDS_REVISION` with unsupported operator `exists` violation.
   - *Justification & replacement coverage:* Required by W4 (`C9` rejects `EXISTS`); also independently verified in `test_validator_c5_c8_c9_c10_and_revision_t8_t9_guards`.
2. [`tests/integration/test_wp02a2_lineage_and_attribution.py`](file:///C:/CT502H/thesis-cti/tests/integration/test_wp02a2_lineage_and_attribution.py):
   - *`NC-3`, `NC-4`, `NC-6` (`L743, L757, L791`):* Added explicit `expected_invocation_id="inv-1"` so those negative controls isolate `PROVENANCE_NOT_SATISFIED`/`NOT_VERIFIABLE` rather than failing earlier at `UNTRACEABLE` after `B0-T00` removed the `None` bypass. Replacement `None`/blank/forged ID controls are tested in `test_attribution_fail_closed_on_missing_blank_stale_forged_invocation_ids`.
   - *`test_r1_02_version_aware_b1_ablation_and_zero_contribution_contract`:* On `case_01_powershell_encoded.json`, W3 fixed `.exe` extraction (`cmd.exe`, `powershell.exe`), lifting all 10 `FLAT` items above `0.41` and placing the 13 `KG_ONLY` candidates (`0.295`–`0.341`) into `BELOW_FUSION_BUDGET_CUTOFF` (with their 18 edges in `DISCONNECTED_GRAPH_EDGE`). Revised `test_r1_02` to assert `DISCOVERED['KG_ONLY'] >= 1`, `delta_kg_candidates >= 1`, `delta_kg_paths >= 1` on `case_01`, plus an independent 1-hop `KG_ONLY` runtime control (`ev-kg-admit-only`) asserting `kg_only_fusion_evidence_count >= 1` and `VERIFIED` attribution.
   - *`test_b0_f01_mixed_citation_negative_control_and_six_stage_lineage`:* Retained as an isolated synthetic 6-stage citation lineage control (`_TestGroundingAdapter` without `category_allowed_fields`); strict `C5` single-category enforcement is verified independently in `test_wp02a3_grounding_and_observables.py`.

---

## 4. Residual Limitation Register

- `RES-01`–`RES-06` from `WP02A.1-R2` and `WP02A.2-B1-R1` remain preserved.
- `RES-07 (On-disk KG & Dense Cache Artifacts):` `outputs/kg_v1_runtime/`, `outputs/kg_strong_eval/runtime_strong/`, `outputs/retrieval_v1/evidence_catalog_cache.json`, and `outputs/retrieval_v1/dense_cache.npz` still contain `218` `benchmark_ground_truth` records on disk (preserved untouched); isolation is enforced in-memory at runtime load (`raw_artifact_physically_isolated=False`, `in_memory_projected_clean=True`).
- `RES-08 (Unavailable Replay Telemetry Categories):` `network_connection` (`devicenetworkevents.jsonl` missing) and `registry_event`/`dns_query`/`process_access` (no MDE telemetry datasets in workspace) fail closed as `TOOL_ERROR` (`MISSING_DATASET` / `UNSUPPORTED_DATASET`).
- `RES-09 (CreationUtcTime on DeviceFileEvents):` Standard `DeviceFileEvents` lacks `FileCreationTime`; `CreationUtcTime` remains `UNMAPPED` unless `FileCreationTime` is present.
- `RES-10 (External LLM Execution):` `actual_external_dispatch_count = 0`, `external_execution_verified = False`; live GroqCloud/Gemini execution remains deferred to `WP02A.4`.
