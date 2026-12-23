# AW09-WP02A.4-B2 — Validator vs. Compiler Condition Contract Matrix

Authoritative shared function: `validate_condition_expression_contract` in `backend/rule_generation/sigma_compiler.py`, invoked by both `DetectionSpecValidator` (`C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION`) and `DeterministicSigmaCompiler.compile`.

| Case | Condition Expression | Declared Selections / Filters | `DetectionSpecValidator` (`C6`) | `DeterministicSigmaCompiler` | `ControlledDeterministicRepairEngine` (R1) |
|---|---|---|---|---|---|
| Valid single selection | `sel_1` | `sel_1`, no filters | `PASS` | `COMPILED` | No repair needed |
| Unambiguous single-selection alias | `selection` | `sel_1`, no filters | `PASS` (canonicalized to `sel_1` in compiler) | `COMPILED` (normalizes `condition` -> `sel_1`) | `ALIGN_SINGLE_SELECTION_ALIAS` (`selection` -> `sel_1`) if triggered |
| Single selection alias with filters | `selection and not flt_1` | `sel_1`, `flt_1` | `FAIL` (`UNKNOWN_CONDITION_IDENTIFIER`) | `INVALID_SPECIFICATION` | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
| Multi-selection bare alias (P01 pattern) | `selection` | `sel_image, sel_nop, sel_whidden` | `FAIL` (`UNKNOWN_CONDITION_IDENTIFIER`) | `INVALID_SPECIFICATION` | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
| Valid multi-selection + filter | `(sel_1 or sel_2) and not flt_1` | `sel_1, sel_2, flt_1` | `PASS` | `COMPILED` | No repair needed |
| Declared selection omitted | `sel_1` | `sel_1, sel_2` | `FAIL` (`DROPPED_PREDICATE`) | `UNSUPPORTED` (`DROPPED_PREDICATE`) | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
| Declared filter omitted | `sel_1` | `sel_1, flt_1` | `FAIL` (`DROPPED_PREDICATE`) | `UNSUPPORTED` (`DROPPED_PREDICATE`) | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
| Unknown identifier | `sel_1 and unknown_sel` | `sel_1` | `FAIL` (`UNKNOWN_CONDITION_IDENTIFIER`) | `INVALID_SPECIFICATION` | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
| Unbalanced / empty parentheses | `(sel_1` or `()` | `sel_1` | `FAIL` (`MALFORMED_CONDITION`) | `INVALID_SPECIFICATION` | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
| Dangling / consecutive operators | `sel_1 and`, `sel_1 and or sel_2` | `sel_1`, `sel_2` | `FAIL` (`MALFORMED_CONDITION`) | `INVALID_SPECIFICATION` | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
| Unmatched wildcard `of` | `1 of bogus_*` | `sel_1` | `FAIL` (`UNKNOWN_CONDITION_IDENTIFIER`) | `INVALID_SPECIFICATION` | Refuses repair (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`) |
