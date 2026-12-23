# TASK 03J-C — Root Cause Report (Task 03J-B Response-Contract Incident)

- **Incident Classification**: **Prompt-Schema Response-Contract Implementation Regression**
- **Frozen Task 03J-B Manifest**: `f5994a1d005baff8aa977c6e41b5faf999b7e937d162d9f5f011d165cce4ce79`
- **Additional LLM Inference Executed**: `0`

## 1. Preserved Empirical Run Summary

- `48` checkpoints (`36 C0_REJECTED` all with `MISSING_DETECTION_OBJECTIVE`, `3 EMPTY_PREDICATE_GROUPS`, `9 DETERMINISTIC_PREFLIGHT_ABSTENTION`, `0 SUCCEEDED` — **0% first-pass coverage preserved**).
- `37` unique inference responses (`37/37` transport OK, `6236.467` s latency, `126,237` prompt tokens, `38,513` eval tokens).
- `37` `DISPATCH_STARTED` and `37` `DISPATCH_COMPLETED` journal entries; `171` event ledger rows; `192` frozen per-cell artifacts verified.
- Transport success does **not** establish response correctness, and BRG-DG semantic effectiveness has **not** yet been evaluated.

## 2. Confirmed Root Cause

1. **System-Prompt Mismatch**: `scripts/run_task03j_final_benchmark.py` called `scripts/run_task03_experiment.py::build_ollama_chat_payload`, which injected the legacy Task 03/03I `SYSTEM_PROMPT` (`incident_analysis_summary`, `required_detection_claims`, `contextual_notes`, `reference_knowledge_utilization`, `graph_evidence_used`, `graph_evidence_utilization`, `rationale`, `limitations_or_abstention`), while `format` passed `BrgdgSelectionDecision.model_json_schema()`.
2. **Missing Top-Level `required` in Schema**: Because `BrgdgSelectionDecision` had defaults on all fields, `model_json_schema()` emitted `"required": None` at the top level.
3. **Observed Effect on 37 Unique Responses**:
   - `predicate_groups` nonempty: `34/37`
   - `selected_aliases` nonempty: `22/37`
   - `detection_objective` nonempty: `2/37`
   - `identified_requirements` nonempty: `1/37`
   - `requirement_to_candidate_mappings` nonempty: `8/37`
   - `unsupported_or_unresolved_requirements` nonempty: `20/37`
   Because `validate_and_resolve_task03j_decision` did not enforce required top-level fields or non-empty `detection_objective`, `36` cells silently received default `detection_objective=""` and reached `C0`, failing with `MISSING_DETECTION_OBJECTIVE`.

## 3. Implemented Fix

- Added isolated `TASK03J_BRGDG_SYSTEM_PROMPT`, `build_brgdg_response_schema()` (explicitly requiring all 14 `BRGDG_REQUIRED_TOP_LEVEL_FIELDS`), and `build_task03j_ollama_chat_payload()` in [task03j_a_brgdg.py](file:///c:/CT502H/thesis-cti/backend/services/task03j_a_brgdg.py).
- Hardened `validate_and_resolve_task03j_decision()` in [run_task03j_final_benchmark.py](file:///c:/CT502H/thesis-cti/scripts/run_task03j_final_benchmark.py) to reject missing required fields, missing `detection_objective` when `abstain=False`, `selected_aliases` mismatch with `predicate_groups`, and missing `abstention_or_partial_scope_reason` or predicate selections when `abstain=True`.
