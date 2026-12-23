# TASK 03J-A — Regression Verification Report

- **Command**: `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task03j_a_brgdg.py -v`
- **Outcome**: `6 passed in 0.56s`
- **Raw Output**: [raw_pytest_output.txt](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_a_behavioral_requirement_guided/raw_pytest_output.txt)
- **Additional LLM Inference Executed**: `0`

## Covered Independent Positive & Negative Fixtures

1. `test_actor_vs_argument_exe_and_optional_context_and_different_fields`: Verifies `ACTOR` (`Image`), `TARGET` (`CommandLine` argument executable & `.dll`), `ACTION` (`-stage`), and `CONTEXT`/`OPTIONAL` (`ParentImage`) on independent synthetic fixtures.
2. `test_same_field_claims_not_interchangeable_vs_explicit_alternative_group`: Verifies distinct `CommandLine` flags (`-stage`, `-verify`) do NOT form an `AlternativeGroup`, while explicit transfer alternatives (`download`, `transfer`) DO form one.
3. `test_verifier_catches_omitted_branch_predicate_overclaim_and_unauthorized_alias`: Verifies P28/P29 rejects `OBJECTIVE_OVERCLAIM` (`-nop`), `GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH`, and `UNAUTHORIZED_ALIASES` (`C99`).
4. `test_cross_observation_conjunction_rejected_by_c0`: Verifies cross-observation conjunctions remain rejected by independent C0 (`c0_accepted=False`).
5. `test_unsupported_semantics_partial_scope_and_insufficient_evidence`: Verifies `UNSUPPORTED_DETECTION_SEMANTICS` for temporal/entropy cues and `INSUFFICIENT_EVIDENCE` when `observed_facts=[]`.
6. `test_kg_support_vs_origin_no_gt_leakage_and_frozen_integrity`: Verifies `GRAPH_ONLY` requirement attribution, zero GT/witness leakage in P27 payloads, and bit-for-bit preservation of Task 03I (`372838bb...`) and Task 03H-C (`0ab1cf1e...`) manifests.
