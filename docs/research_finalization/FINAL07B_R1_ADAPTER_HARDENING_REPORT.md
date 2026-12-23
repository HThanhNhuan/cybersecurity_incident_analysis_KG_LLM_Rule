# FINAL07B-R1 — Adapter Hardening Report (B-R1-A & B-R1-B)

## 1. Observation Authorization Hardening (`e2_adapter.py`)
- Replaced `_extract_local_context()` with `_resolve_target_mention_context()` which:
  1. Verifies supplied `char_span` bounds (`0 <= s < e <= len(text)`) and exact case-insensitive substring match (`INVALID_OR_MISMATCHED_SOURCE_SPAN` on mismatch).
  2. When `char_span` is omitted, searches word-bounded occurrences; rejects `0` matches (`TARGET_MENTION_NOT_FOUND_IN_TEXT`) and `> 1` matches (`AMBIGUOUS_MULTIPLE_OCCURRENCES_WITHOUT_SPAN`) without falling back to the full report.
  3. Splits sub-clauses on `\n`, `;`, `. ` (excluding `e.g.`), and contrast/conjunction connectors (`, but `, `, while `, `, whereas `, `, however `, `, although `, ` while `, ` whereas `).
- `_classify_executable_name_observation()` enforces target-specific rejection for:
  - `negated_observation` tag (`NEGATED_OBSERVATION_TAG`)
  - Missing evidence (`_MISSING_EVIDENCE_RE` -> `MISSING_EVIDENCE_CONTEXT`)
  - Pre-target and post-target negation (`_PRE_NEGATION_RE`, `_POST_NEGATION_RE` -> `TARGET_NEGATED_IN_CLAUSE`)
  - Hypothetical / analyst recommendations (`_HYPOTHETICAL_OR_REC_RE`)
  - Reference / documentation mentions (`_REFERENCE_OR_DOC_RE` -> `REFERENCE_OR_DOCUMENTATION_CONTEXT`)
  - Execution verbs bound closer to another executable in the same sub-clause (`EXECUTION_BOUND_TO_OTHER_EXECUTABLE`)
  - Ambiguous indicators lacking target execution context (`AMBIGUOUS_INDICATOR_WITHOUT_EXECUTION_CONTEXT`)

## 2. Source Provenance & Grounding Distinction (B-R1-B)
- `obs_records` distinguishes `source_kind = "STRUCTURED_TELEMETRY"` (`OBS-01` from key-value/JSON telemetry) from `source_kind = "NARRATIVE_OBSERVABLE"` (promoted ST-1 observables).
- `adapter_diagnostics.observable_decisions` records `source_ref`, `observable_type`, `value`, `role`, `tags`, `char_span`, `span_verified`, `authorization_decision`, `authorization_reason`, `source_kind`, and `normalization_decision`.
- `platform_grounding` and `logsource_grounding` explicitly distinguish `EXPLICIT`, `INFERRED_FROM_STRUCTURED_TELEMETRY`, `INFERRED_FROM_NARRATIVE_EXTENSION_UNCONFIRMED`, `INFERRED_FROM_NARRATIVE_OBSERVABLE`, and `UNKNOWN`—ensuring a filename extension alone is never represented as direct proof of the operating system.
- **Boundary Statement**: These deterministic, bounded heuristics address the verified adapter authorization defects and do not constitute generalized natural-language understanding.
