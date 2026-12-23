# Task 03J-E2 Batch 02 Rejection Audit

## Summary
Batch 02 had **2 rejected cells** out of 10 newly executed cells. Both are **genuine scientific/model rejections** — neither indicates a verifier bug or regression in P32–P49.

## 1. `pub_03_otrf_esentutl_sam_copy__M2_A` (`C0_REJECTED` -> `GENUINE_GROUNDING_REJECTION`)
- **Generated Objective:** `"Detect execution of esentutl.exe"`
- **Selected Aliases / DNF:** `['C03']` (`Image endswith \esentutl.exe`), `predicate_groups = [['C03']]`.
- **Rejection Cause:** `EXECUTABLE_VERIFICATION_REQUIREMENT_UNSATISFIED: MUST_PAIR_WITH_COMMAND_OR_TARGET_PREDICATE` (C0).
- **Classification:** **Genuine model-generation failure.** The model omitted all CommandLine/Target predicates, producing a bare binary-only rule rejected cleanly by C0.

## 2. `pub_03_otrf_esentutl_sam_copy__M2_B` (`BEHAVIORAL_VERIFICATION_REJECTED` -> `BEHAVIORAL_REJECTION`)
- **Generated Objective:** `"Detect execution of esentutl.exe with command line containing /d or /y"`
- **Selected Aliases / DNF:** `['C01', 'C03']` (`Image endswith \esentutl.exe` AND `CommandLine contains /d`), `predicate_groups = [['C03', 'C01']]`.
- **Rejection Cause:** `OBJECTIVE_OVERCLAIM:['/y']`.
- **Classification:** **Genuine behavioral inconsistency / model overclaim.** The model explicitly claimed `"/d or /y"` in the objective while omitting `/y` from `selected_aliases` and `predicate_groups`. Confirming P43 precision: `pub_03__M3` (which selected both `/d` and `/y`) passed, whereas `pub_03__M2_B` (which omitted `/y`) was rightly rejected.
