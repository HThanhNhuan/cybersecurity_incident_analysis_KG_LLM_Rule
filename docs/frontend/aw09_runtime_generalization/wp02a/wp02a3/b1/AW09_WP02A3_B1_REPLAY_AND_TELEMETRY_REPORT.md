# AW09-WP02A.3-B1 — Replay and Telemetry Report

**Document ID:** `AW09_WP02A3_B1_REPLAY_AND_TELEMETRY_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`

---

## 1. Category-to-Dataset Resolution & Fail-Closed Replay Boundaries

[`ReplayWorkflowService`](file:///C:/CT502H/thesis-cti/backend/application/services/replay_workflow_service.py) enforces `CATEGORY_TO_TELEMETRY_FILENAME`:
- `process_creation` -> `deviceprocessevents.jsonl` (`FieldNormalizer(get_mde_process_normalization_config())`)
- `file_event` -> `devicefileevents.jsonl` (`MDEFileEventNormalizer()`)
- `network_connection` -> `devicenetworkevents.jsonl` (missing on disk -> `TOOL_ERROR` / `MISSING_DATASET`)
- `registry_event`, `dns_query`, `process_access`, or unknown -> `None` (no silent fallback to `deviceprocessevents.jsonl` -> `TOOL_ERROR` / `UNSUPPORTED_DATASET`)

Additional hardened invariants:
- Unsupported predicate operators raise `ValueError` inside `_resolve_executable_rule` and are recorded as `TOOL_ERROR` (`EXECUTION_FAILURE`) instead of silently coercing to `EQUALS`.
- Frozen-case disk extraction requires **both** `EXACT_LOGICAL_RULE_TO_CASE.get(logical_rule_id) == case_id` and `authoritative_case_id == case_id` (title/substring hijacking blocked).
- When `records_seen > 0` and `records_executable == 0` with `records_skipped == records_seen`, replay fails closed as `TOOL_ERROR` (`NORMALIZATION_FAILURE`).
- `EvaluationWorkflowService` remains unmodified and preserves `GROUND_TRUTH_UNAVAILABLE` with `null` precision/recall/F1 for all custom rules.

---

## 2. Conservative `DeviceFileEvents` Normalization (`B1-F03`, `B1-F04`)

[`app44d_mde_mapping.py`](file:///C:/CT502H/thesis-cti/backend/rule_execution/app44d_mde_mapping.py) preserves `map_mde_process_event` untouched and adds `map_mde_file_event` + `MDEFileEventNormalizer`:
- **Timestamp semantics (`B1-F03`):** `Timestamp`/`TimeGenerated` map strictly to `EventTimestamp`, **never** to `CreationUtcTime`. `CreationUtcTime` requires explicit `FileCreationTime` source-schema evidence and otherwise stays unmapped (`provenance["CreationUtcTime"] = "UNMAPPED"`).
- **Conservative path resolution (`B1-F04`):** `_join_mde_path_and_filename()` accepts complete paths (`basename == FileName`), joins directory-only paths (`PreviousFolderPath + PreviousFileName`), and returns `(None, None)` on conflicting full paths (`C:\Windows\System32\cmd.exe` + `evil.exe`), missing filenames with directory-only paths, filenames containing `/` or `\`, incomplete rename metadata (`UNMAPPED_INCOMPLETE_RENAME`), and non-filesystem identifiers (Exchange mailbox strings).
- **Passthrough precedence (`B1-F04`):** When MDE source fields are present, `MDEFileEventNormalizer` runs `map_mde_file_event` first and blocks raw canonical-looking keys (`TargetFilename`, `CreationUtcTime`) from silently overriding MDE schema mapping.
