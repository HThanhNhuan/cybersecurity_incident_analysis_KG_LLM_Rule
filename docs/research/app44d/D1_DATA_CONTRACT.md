# APP-4.4D D1 — Telemetry Dataset Contract (v0.1, proposed)

**Status:** PROPOSED CONTRACT; no new labeled telemetry has been produced by this package.

## Event JSONL schema
Each line is a single JSON object with:

| Field | Type | Meaning |
|---|---|---|
| `event_id` | unique string | Immutable per-event ID |
| `scenario_id` | string | Scenario or case grouping |
| `label` | `ATTACK`, `BENIGN`, `UNKNOWN` | Truth label established *without* using rule match as the basis |
| `label_provenance` | string or null | Traceable reference to how truth was assigned; required for ATTACK/BENIGN |
| `origin` | `SYNTHETIC_PROCEDURE_DERIVED`, `REAL_LABELED`, `REAL_UNLABELED`, `OTHER_DISCLOSED` | Actual event provenance, no fictional capture claim |
| `split` | `DEVELOPMENT`, `HOLDOUT`, `DIAGNOSTIC` | Prevents undisclosed tune/test reuse |
| `logsource` | object | `category`, `product`, optional `service` |
| `normalized_fields` | object | Actual normalized telemetry, not expected rule match flags |
| `raw_reference` | string or null | Optional link/path to immutable raw source |

## Example (illustrative; not a validated labeled incident)
```json
{"event_id":"example-01","scenario_id":"example-procedure","label":"UNKNOWN","label_provenance":null,"origin":"OTHER_DISCLOSED","split":"DIAGNOSTIC","logsource":{"category":"process_creation","product":"windows","service":"sysmon"},"normalized_fields":{"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -enc <REDACTED>"},"raw_reference":null}
```

## Hard rules
- ATTACK/BENIGN labels need nonempty `label_provenance`; UNKNOWN can be unlabeled.
- Within one specific rule's confusion matrix, only events with compatible logsource and all required fields, successful evaluation, and binary truth labels are eligible.
- `SKIPPED_LOGSOURCE`, `SKIPPED_MISSING_FIELDS`, `EVALUATION_ERROR` and `UNKNOWN_TRUTH` are separate accounting buckets.
- `HOLDOUT` must not be chosen or rewritten after looking at rule performance; record any known historical semantic exposure.
- Exact duplicated event IDs are invalid. Near-duplicate variant families should be grouped and disclosed; don't split across tune/test without a group-aware policy.

## Reconciliation with existing EXP-B
- Primary Case 04: 8 `process_creation` events (4 attack, 4 benign), **design** not a claim of new measurements.
- Diagnostic Case 04: 4 `process_access` events (2 attack, 2 benign). Process-creation rule is incompatible; skip rather than TN/FN.
- Keep separate reporting tiers. Do not merge this case with historical RULE-5 to claim an independent experiment absent a defined sampling and contamination protocol.

## Validation utility
Run `python scripts/validate_app44d_dataset.py path/to/telemetry_events.jsonl`. A successful schema check **does not** mean its labels or claims are independently verified; that requires provenance audit.
