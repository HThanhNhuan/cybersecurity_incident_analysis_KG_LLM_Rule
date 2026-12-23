# AW09-WP02A.4-B0 — Targeted Preflight Residual Closure Addendum (RES-01 to RES-05)

**Scope:** Targeted residual closure within the authorized `AW09-WP02A.3-B1` file allowlist (`backend/rule_execution/app44d_mde_mapping.py`, `backend/tickets/observable_extractor.py`, `backend/application/integration/grounding_contract_adapter.py`) plus `tests/unit/test_wp02a4_b0_preflight.py`.
**Frozen B1 Package Integrity:** `wp02a3/b1/**` and `AW09_WP02A3_B1_REVIEW.zip` remain 100% untouched.

## Summary of Closures

| Residual ID | Finding & Resolution | Verification |
|---|---|---|
| **RES-01** | Sampled `20,000` rows of `devicefileevents.jsonl`: `FileCreationTime count = 0`, `CreationUtcTime count = 0`. Removed `FileCreationTime` fallback in `map_mde_file_event`; `CreationUtcTime` remains strictly `UNMAPPED` on `DeviceFileEvents`, while `EventTimestamp` preserves `Timestamp`/`TimeGenerated`. | `test_res01_mde_device_file_events_creation_utc_time_strictly_unmapped` (PASS) |
| **RES-02** | Sampled `20,000` rows of `devicefileevents.jsonl`: `1,094` `PreviousFolderPath` rows end in dotted versioned/GUID directories (e.g. `16.0.19328.20158OfficeC2R4DEFB514-...`). Updated `_join_mde_path_and_filename` to reject URL-like `://`, `.`/`..` dot segments, and unknown short-alpha extension conflicts (`^[A-Za-z]{1,6}$`) while preserving dotted version/GUID directories and extensionless files. | `test_res02_mde_path_join_conflict_dot_url_and_versioned_dir_guards` (PASS) |
| **RES-03** | Aligned `COMMAND_LINE_ASSIGN_PATTERN` `char_span` to trimmed `cmd_val` (`text[start:end] == raw_value`). Added `_has_local_negation` (clause-local, avoiding `-NoP`/`-NonI` flags) tagging negated tokens with `"negated_observation"`. Updated `GroundingContractAdapter` to exclude `"negated_observation"` observables from positive category triggers. | `test_res03_command_line_span_alignment_and_negated_observation_guard` (PASS) |
| **RES-04** | Recorded full 8-column accounting across all 6 categories against the real catalog (below), separating `NOT_REACHED` (uncorroborated synthetic `c2.evil.org` stopped at `SPEC_VERIFIED: NEEDS_REVISION`) from `TOOL_ERROR` (`UNSUPPORTED_DATASET` when `dns_query` is corroborated in evidence). | `test_res04_dns_query_reaches_replay_tool_error_when_corroborated` (PASS) & `wp02a4_b0_preflight_diagnostics.json` |
| **RES-05** | Verified deterministic 2-invocation single-turn repair (`provider.call_count == 2`, `repair_attempted == True`, `single_turn_repair_policy == "ENABLED_MAX_1"`, `active_invocation_id == expected_repair_invocation_id`, `repair_provider_telemetry` recorded) plus negative controls (`DISABLED` -> 1 call, no persistence; `REJECTED` -> 2 calls, no persistence; `FAILED` -> 2 calls, no persistence). | `test_res05_deterministic_two_invocation_repair_and_negative_controls` (PASS) |

## RES-04 Six-Category E2E Accounting (Real Runtime Catalog, Offline Stub Provider)

| Expected Category | Grounded Categories | Reached Stage | Invocations | Spec Status | Persisted | Replay Status / Outcome | Evaluation Status (Metrics?) |
|---|---|---|---:|---|---|---|---|
| `process_creation` | `["process_creation"]` | `RULE_READY` | 1 | `VERIFIED` | `True` | `PASS` / `PASS` | `GROUND_TRUTH_UNAVAILABLE` (`False`) |
| `file_event` | `["process_creation", "file_event"]` | `RULE_READY` | 1 | `VERIFIED` | `True` | `PASS` / `PASS` | `GROUND_TRUTH_UNAVAILABLE` (`False`) |
| `registry_event` | `["registry_event"]` | `RULE_READY` | 1 | `VERIFIED` | `True` | `TOOL_ERROR` / `UNSUPPORTED_DATASET` | `GROUND_TRUTH_UNAVAILABLE` (`False`) |
| `dns_query` (uncorroborated `c2.evil.org`) | `["dns_query", "network_connection"]` | `SPEC_VERIFIED` | 1 | `NEEDS_REVISION` | `False` | `NOT_REACHED` / `NOT_REACHED` | `NOT_REACHED` (`False`) |
| `dns_query` (corroborated in `test_res04`) | `["dns_query"]` | `RULE_READY` | 1 | `VERIFIED` | `True` | `TOOL_ERROR` / `UNSUPPORTED_DATASET` | `GROUND_TRUTH_UNAVAILABLE` (`False`) |
| `process_access` | `["process_access"]` | `RULE_READY` | 1 | `VERIFIED` | `True` | `TOOL_ERROR` / `UNSUPPORTED_DATASET` | `GROUND_TRUTH_UNAVAILABLE` (`False`) |
| `network_connection` | `["network_connection"]` | `RULE_READY` | 1 | `VERIFIED` | `True` | `TOOL_ERROR` / `MISSING_DATASET` | `GROUND_TRUTH_UNAVAILABLE` (`False`) |

## Isolated Regression Verification

- Runner: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a4/b0/run_b0_isolated.py` (wrapping B1-R1 `isolated_test_runner.py` with `wp02a4_b0_protected_before.json`).
- Result: **196 passed, 0 failed** (`preflight_regression.json`), `self_test_passed: true`, `protected_matched_count: 812/812`, `suite_blocked_write_attempts: []`, `suite_blocked_network_attempts: []`.
