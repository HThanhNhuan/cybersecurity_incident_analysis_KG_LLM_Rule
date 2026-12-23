# AW09-WP02A.3-B0 — Acceptance & Protected Integrity Report

**Status:** Read-Only Investigation & Isolated Diagnostics Complete (`0` production edits, `0` test edits, `0` live LLM calls, `0` DB writes)  
**Verified Protected Integrity Manifest:** [wp02a3_b0_protected_before.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/wp02a3_b0_protected_before.json) & [wp02a3_b0_protected_after.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/wp02a3_b0_protected_after.json)

---

## 1. Mandatory `AW09-WP02A.3-B0` Boundary Compliance

| Boundary Constraint | Verification Result | Evidence Source |
|---|---|---|
| Zero production source file modifications | **PASS** | Pre/post `git status --short` diff shows zero changes outside `docs/frontend/aw09_runtime_generalization/wp02a/wp02a3/b0/` |
| Zero existing test file modifications | **PASS** | Checked under protected manifest (`1,511/1,511` matched) |
| Zero external LLM API requests | **PASS** | `isolated_test_runner.py` blocked outbound non-loopback TCP sockets (`nc_external_network: BLOCKED`), suppressed `.env` (`dotenv_suppressed: true`), zero live provider calls made |
| Zero historical database writes | **PASS** | `data/app.db` SHA-256 unchanged (`a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`); DB audits opened with `?mode=ro`; isolated tests ran against disposable temp SQLite copy (`nc_raw_db_open` & `nc_sqlite_writable` self-tests verified blocked) |
| Zero historical artifact / KG / cache modifications | **PASS** | `outputs/**`, `data/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `scratch/thesis_reference/**`, `wp01`–`wp02a2` verified `1,511/1,511` unchanged |
| Stopped strictly at `B0` boundary (no `B1`, `WP02A.4`, `WP02B`, `WP02C`, or `WP03` edits) | **PASS** | Only investigation reports, machine-readable JSON diagnostics/matrices, manifests, logs, and review zip created under `wp02a3/b0/` |

---

## 2. Diagnostic & Audit Verification Checklist

1. **Isolated `B1-R1` Negative-Control Self-Tests (`wp02a3_b0_diagnostics.json`):**
   - `nc_raw_db_open`: `BLOCKED:B1_R1_PROTECTED_WRITE_BLOCKED`
   - `nc_sqlite_writable`: `BLOCKED:B1_R1_PROTECTED_SQLITE_WRITE_BLOCKED`
   - `nc_outputs_write`: `BLOCKED:B1_R1_PROTECTED_WRITE_BLOCKED`
   - `nc_external_network`: `BLOCKED:B1_R1_EXTERNAL_NETWORK_BLOCKED`
   - `disposable_db_accessible`: `true`, `dotenv_suppressed`: `true`
   - `suite_blocked_write_attempts`: `[]`, `suite_blocked_network_attempts`: `[]`
2. **Empirical Diagnostic Confirmations Observed:**
   - `B0-T00`: Contract-level `expected_invocation_id=None` promotion bypass reproduced (`verified_evidence_ids=["ev_diag_real_001"]` vs. `UNTRACEABLE` when matched against explicit `expected_invocation_id`); workflow repair path self-referential assignment verified (`generation_workflow_service.py:2334-2337`), plus unwired `max_repair_attempts` (`L1783-1790`).
   - `B0-T03`: Reproduced `.exe`/`.dll` false rejection and `.hta`/`.lnk` false `domain` acceptance (`ST-1`), exclusive category shadow dropping `process_creation` (`Stage 7`), `"service": "<sysmon | powershell | ...>"` prompt-to-`C8` failure (`NEEDS_REVISION`), unrepairable `C8` service in `ControlledDeterministicRepairEngine` (`NO_GROUNDED_CORRECTION_AVAILABLE`), `C8` rejection of `dataset="DeviceProcessEvents"`, and `C9` vs. compiler `UNSUPPORTED_OPERATOR` on `EXISTS`.
   - `B0-T05`: Confirmed `218` `benchmark_ground_truth` records inside `outputs/retrieval_v1/evidence_catalog_cache.json` (`11,539` total), `39` canonical entities referencing `bgt` IDs in both `canonical_entities.json` & `canonical_entities_v1_2.json`, `218` orphaned `bgt` `EvidenceNode`s in `outputs/kg_v1_runtime/runtime_nodes.jsonl` & `outputs/kg_strong_eval/runtime_strong/runtime_nodes.jsonl`, active `5/10` (`q1`) & `7/10` (`q2`) Stage 4 BGT top-k leakage, Stage 5 `physically_isolated_runtime_graph=False`, and Stage 6 excluding them post-hoc in `excluded_candidates`.
   - `B0-T06`: Probed `ExternalSigmaValidator` (`pySigma 1.5.1`) PASS across all 6 generic categories, `SplunkBackendAdapter` PASS on `none`/`sysmon`/`splunk_windows`, `splunk_cim` `UNSUPPORTED` on `network_connection`/`dns_query`/`process_access`/`security`/`powershell`, and silent `deviceprocessevents.jsonl` / `EQUALS` fallbacks in `ReplayWorkflowService`.
