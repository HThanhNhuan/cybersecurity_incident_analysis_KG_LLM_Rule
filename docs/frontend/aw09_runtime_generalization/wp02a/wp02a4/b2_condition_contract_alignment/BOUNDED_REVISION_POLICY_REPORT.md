# AW09-WP02A.4-B2 — Bounded Revision Policy Report

## 1. Policy Scope

`ControlledDeterministicRepairEngine` (`backend/detection_spec/draft_revision.py`) operates under `R1_SINGLE_REVISION` with **zero LLM calls** (`NO_PROMPT_DETERMINISTIC_REPAIR`) and strictly bounded deterministic transformations.

## 2. Condition Expression (`E_CONDITION_SYNTAX`) Rules

1. **Classification (`_CODE_RULES`)**:
   - Expanded `E_CONDITION_SYNTAX` regex to:
     `r"condition expression|condition identifier|condition wildcard|not referenced in condition"`
2. **Unambiguous-Only Repair (`ALIGN_SINGLE_SELECTION_ALIAS`)**:
   - Triggered ONLY when:
     - `len(new.selection_conditions) == 1`
     - `not new.filters` (zero filters)
     - `(new.condition or "").strip().lower() == "selection"`
     - `new.selection_conditions[0].selection_id != "selection"`
   - Action: rewrites `new.condition` to `new.selection_conditions[0].selection_id`.
3. **Fail-Closed Refusal (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`)**:
   - In all other `E_CONDITION_SYNTAX` cases (multiple selections, any filter present, dropped predicates, unknown identifiers, unbalanced parentheses, dangling/consecutive operators, unmatched wildcards), `ControlledDeterministicRepairEngine` **never guesses** `AND` vs `OR` and instead appends `"CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE"` to `unrepairable`.

## 3. P01 Offline Replay Behavior Under Bounded Policy

- **Baseline**: `NEEDS_REVISION` (`C6=FAIL` on undeclared `'selection'` vs `['sel_image', 'sel_nop', 'sel_whidden']`; `C7=FAIL` on ungrounded `'T1059.001'`).
- **R1 Deterministic Revision**:
  - `C7`: applies `DROP_UNGROUNDED_ATTACK_TECHNIQUE` (drops `'T1059.001'`).
  - `C6`: refuses to guess boolean combination across 3 selections (`unrepairable: ["CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE"]`).
- **Post-Revision**: `NEEDS_REVISION` (`C7=PASS`, `C6=FAIL`). Sigma compilation remains blocked (`validator_compiler_agreed_reject=True`).
