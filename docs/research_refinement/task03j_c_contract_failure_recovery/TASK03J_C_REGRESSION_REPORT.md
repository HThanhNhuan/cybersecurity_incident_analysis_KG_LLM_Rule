# TASK 03J-C — Contract & Regression Test Report

- **Command**: `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task03j_c_contract_recovery.py tests/unit/test_task03j_a_brgdg.py -v`
- **Outcome**: `12 passed in 2.51s`
- **Raw Log**: [raw_pytest_output.txt](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_c_contract_failure_recovery/raw_pytest_output.txt)
- **Additional LLM Inference Executed**: `0`

## Verified Contract Guarantees

1. `TASK03J_BRGDG_SYSTEM_PROMPT` and `build_brgdg_response_schema()` match all 14 `BRGDG_REQUIRED_TOP_LEVEL_FIELDS`, with zero legacy Task 03/03I field instructions.
2. `validate_and_resolve_task03j_decision` rejects missing required fields, missing `detection_objective` on non-abstained responses, empty `predicate_groups`, `selected_aliases` mismatches, unauthorized aliases, and invalid abstentions before C0.
3. All `37` historical Task 03J-B raw responses are accurately flagged as contract failures without silently defaulting into C0.
4. Valid mocked `BrgdgSelectionDecision` payloads pass schema -> materialization -> C0 -> P28 verifier -> Sigma compilation (`SUCCEEDED`).
5. All frozen Task 03J-B (`f5994a1d005b...`), Task 03I (`372838bbf443...`), and Task 03H-C (`0ab1cf1e...`) manifests remain untouched.
