# Task 04B Selector Policy vs. Implementation Consistency Audit (P53)

Source inspected: `backend/services/task04a_deterministic_selector.py` (`task04a_deterministic_v1`, preserved unmodified).

## 1. Confirmed Policy-to-Implementation Discrepancies
1. **`branch_local_reqs` extracted but unused:** Line 160 computes `branch_local_reqs = [r for r in req_bundle.requirements if r.modality == "BRANCH_LOCAL_REQUIRED"]`, and line 334 hardcodes `branch_local_required_claims=[]`. `branch_local_reqs` is never enforced in branch construction or coverage tracking.
2. **`alternative_claim_groups` always empty:** Line 335 hardcodes `alternative_claim_groups=[]` even when `alt_slot_choices` (lines 201–215) expands `ALTERNATIVE_GROUP` requirements into multiple `predicate_groups` branches.
3. **Unresolved-requirement handling mismatch:** `TASK04A_DETERMINISTIC_SELECTION_POLICY.md` stated the selector abstains immediately if any `UNRESOLVED` requirement lacks a candidate mapping. In actual code (lines 161, 305–306), `unresolved_reqs` does **not** trigger abstention; instead it populates `unsupported_or_unresolved_requirements` and sets `reduced_scope_explicit = True`.
4. **Cross-observation branch deduplication & ranking:** The policy doc claimed cross-observation branch deduplication by `(field, operator, normalized_value)` signature. The implementation (lines 275–290) appends every C0-valid branch across `obs_reports` up to `MAX_TOTAL_DNF_BRANCHES = 12` without cross-observation signature deduplication, and `alt_combos[:MAX_BRANCH_COMBINATIONS_PER_OBS]` (`32`) truncates combinations in observation-iteration order before full branch ranking.
5. **Coarse timer resolution:** Line 124 uses `time.monotonic()`, whose ~1–15.6 ms Windows clock resolution recorded `0.0` on 31 of 32 deterministic selections.

## 2. Observed Impact on the 32 Frozen Cells
- On the 16 benchmark tickets, `extract_behavioral_requirements_v2` produced `0` `BRANCH_LOCAL_REQUIRED` requirements, so unused `branch_local_reqs` caused no divergence on the 32 frozen cells, though it would drop `BRANCH_LOCAL_REQUIRED` constraints on future tickets that emit them.
- `syn_02`, `syn_03`, and `syn_05` emitted duplicate multi-observation branches where multiple observations yielded C0-valid branches.
- Frozen Task 04A decisions are preserved unmodified; any future fix (e.g., enforcing `branch_local_reqs`, populating `alternative_claim_groups`, cross-observation branch deduplication, `time.perf_counter()`) should be run as a separately versioned exploratory experiment (e.g. `task04c_deterministic_v2`).
