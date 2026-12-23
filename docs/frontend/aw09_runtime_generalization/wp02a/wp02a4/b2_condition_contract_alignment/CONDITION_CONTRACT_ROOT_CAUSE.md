# AW09-WP02A.4-B2 — Condition Contract Root Cause Analysis

## 1. Summary

In the V3 live diagnostic (`run_id=29280990-997a-4756-85dd-c22045df030b`, `invocation_id=cd6f50cc-35a9-4b8d-9852-ef8088403f68`, `provider_request_id=req_01m8ztv7rwedqa5syhx779jv97`), `openai/gpt-oss-20b` emitted three `selection_conditions` (`sel_image`, `sel_nop`, `sel_whidden`) while setting `condition = "selection"`.

- `DetectionSpecValidator` (`C6`) passed the draft on condition syntax (`C6=PASS`) because it treated `"selection"`, `"filter"`, `"filters"`, and `"selections"` as unconditional `KNOWN_KEYWORDS` even when those identifiers were not declared in `selection_conditions` or `filters`.
- `DeterministicSigmaCompiler` rejected `"selection"` with `UNKNOWN_CONDITION_IDENTIFIER` / `INVALID_SPECIFICATION` because Sigma compilation requires every non-keyword identifier in `condition` to exist in the compiled `selections` dictionary (`selection_conditions` + `filters`) and requires every declared selection/filter to be referenced (`DROPPED_PREDICATE`).

This was a general validator-vs-compiler contract inconsistency affecting any multi-selection or filtered `DetectionSpecification`, not a P01-specific defect.

## 2. Specific Contract Gaps Identified

1. **Unconditional `KNOWN_KEYWORDS` Whitelist in `C6`**:
   `DetectionSpecValidator` (`C6`) previously included `"selection"`, `"filter"`, `"filters"`, and `"selections"` in `KNOWN_KEYWORDS`, masking undeclared `"selection"` references whenever `selection_id != "selection"`.
2. **Missing Grammar & Predicate-Coverage Parity in `C6`**:
   `C6` did not share the compiler's balanced-parentheses, empty-parentheses, consecutive/dangling operator, unmatched wildcard, and `DROPPED_PREDICATE` (declared `selection_id` / `filter_id` omitted from `condition`) checks.
3. **Unaligned Prompt Contract**:
   `SYSTEM_PROMPT_TEMPLATE` and `USER_PROMPT_TEMPLATE` in `backend/detection_spec/prompt_builder.py` did not explicitly state Rule 7 (`Condition Expression Contract`), and `USER_PROMPT_TEMPLATE` previously showed `"condition": "selection"` as the schema placeholder.
4. **Missing Bounded `E_CONDITION_SYNTAX` Handling in Deterministic Revision**:
   `ControlledDeterministicRepairEngine` lacked an explicit `E_CONDITION_SYNTAX` handler, and `_CODE_RULES` did not map `"condition wildcard"` or `"not referenced in condition"` to `E_CONDITION_SYNTAX`.

## 3. Execution Note (PowerShell Flag Equivalence)

During operator diagnostics on Windows PowerShell, `-nop` (`-NoProfile`) is **not** equivalent to `-ExecutionPolicy Bypass`: `-NoProfile` only skips loading PowerShell profile scripts and does not alter script execution policy.
