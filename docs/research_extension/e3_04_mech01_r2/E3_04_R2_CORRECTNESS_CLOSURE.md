# E3-04-R2 Correctness Closure (`task03k_e3_m1_v1`, rev `r2`)

**MECH-01 Correctness Decision:** `MINIMAL_CORRECTNESS_GATE_SATISFIED`  
**Isolated Workspace:** `C:\CT502H\sigmagen-e3-research` (branch `e3/mech01-r1`, base snapshot commit `e5757e38ca4f1976fe1d9023b2e625859223ab89`)  
**Original Repository (`C:\CT502H\thesis-cti`):** Untouched (`original_repo_protected_match: true`, 12/12 protected targets verified pre/post).

## 1. Mandatory Fixes Implemented & Verified (`14 / 14` Offline Tests Passed, `0` LLM Calls)

| Section | Correction Implemented in `preservation_engine.py` | Verified By |
|---|---|---|
| **3A** | Implemented `_atomic_operator_satisfies()` with directional, operator-aware checks (`equals`, segment-level `endswith`, `startswith`, directional `contains`, `re`), rejecting weaker shorter suffixes (`shell.exe` vs `powershell.exe`) and unsupported operators (`regex_magic`). | `test_3a_weaker_substring_and_bad_operator_rejected` (PASSED) |
| **3B** | Implemented `classify_reference_support()` distinguishing `VERIFIED_PREDICATE_SUPPORT`, `LEXICAL_OVERLAP_ONLY`, and `UNSUPPORTED_OR_INDETERMINATE`; enforced observation & substantive reference checks for **every** selected predicate (including extra unselected predicates) and rejected duplicate candidate/observation/reference IDs. | `test_3b_reference_existence_vs_substantive_support_and_extra_predicate` (PASSED) |
| **3C** | Removed first-match CLI fallback (`or all_scoped[:1]`) in `extract_mech01_requirements()`, preserved `qualifier_parent_id`, and distinguished raw M3 prompt provenance (`15/15` positive M3 prompt payloads lack `source_kind`/`origin`) from documented adapter replay (`FROZEN_E2_M3_OBSERVED_FACTS_CONTRACT`). | `test_3c_no_first_match_cli_reuse_for_unrelated_flag` (PASSED) |
| **3D** | Enforced per-branch `GLOBAL_REQUIRED`, explicit `branch_<idx>` validation for `BRANCH_LOCAL_REQUIRED`, and fail-closed rejection of `ALTERNATIVE_GROUP` (`UNSUPPORTED_ALTERNATIVE_GROUP_SEMANTICS`). | `test_3d_alternative_group_and_invalid_branch_local_fail_closed` (PASSED) |
| **3E** | Checked actual `audit_objective_predicate_consistency_v4()` return contract (`blocks_compilation` / `objective_logic_consistent`), blocking promotion to `VERIFIED` (`REJECTED_BY_AUDIT_V4`) when objective and predicates conflict. | `test_3e_audit_v4_inconsistency_blocks_verified_promotion` (PASSED) |
