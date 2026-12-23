# AW09-WP02A.4-B2 — Bounded Revision Reachability Report

## 1. Consistent Single-Selector Alias Policy

- **Shared Contract (`validate_condition_expression_contract`)**: Preserves historical positive behavior by allowing bare `"selection"` ONLY when `len(declared_selection_ids) == 1` and `len(declared_filter_ids) == 0` (canonicalizing `final_condition` to the sole `selection_id`).
- **Auditability**: `DeterministicSigmaCompiler` emits the canonicalized `final_condition` in the compiled Sigma rule rather than silently leaving an unresolvable `"selection"` key.
- **Reachability (`ControlledDeterministicRepairEngine.ALIGN_SINGLE_SELECTION_ALIAS`)**: Because `validate_condition_expression_contract` accepts the unambiguous 1-selection/0-filter alias directly, normal `DetectionSpecValidator` -> `RevisionOrchestrator` runs do not trigger `E_CONDITION_SYNTAX` on that case. `ALIGN_SINGLE_SELECTION_ALIAS` serves as a defense-in-depth deterministic normalizer when `E_CONDITION_SYNTAX` feedback is supplied under the exact same 1-selection/0-filter guard.
- **Ambiguous Conditions**: Any multi-selection `"selection"`, `"selection"` with filters, omitted predicate, malformed grammar, or unmatched wildcard triggers `C6=FAIL` -> `E_CONDITION_SYNTAX` -> `RevisionOrchestrator` -> `ControlledDeterministicRepairEngine`, which refuses to guess and appends `"CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE"`.

## 2. Classification Ordering Fix (`C6` vs `C9`)

In `backend/detection_spec/draft_revision.py`, `_CODE_RULES` was reordered so `E_CONDITION_SYNTAX` (`C6`) is evaluated **before** `E_OPERATOR_VALUE_SEMANTICS` (`C9`). As a result, `"Condition wildcard 'bogus_*' does not match any declared selection."` classifies as `E_CONDITION_SYNTAX` (`C6`), while operator value wildcards (e.g. `"equals contains wildcard syntax"`) remain `E_OPERATOR_VALUE_SEMANTICS` (`C9`). Verified end-to-end through `DetectionSpecValidator` -> `classify_message` -> `RevisionOrchestrator` -> `ControlledDeterministicRepairEngine`.
