# SIGMAGEN — TASK 03I-C FINAL MECHANICAL RELEASE PATCH REPORT

## 1. Release Decision & Execution Posture

- **Protocol**: Protocol A (full paired 48-cell benchmark across `M2_A`, `M3`, `M2_B`)
- **Additional LLM Inference Executed**: `0`
- **New Live Request Budget**: `38` (`NEW_LIVE_REQUEST`)
- **Identical-Batch Reuse**: `4` (`REUSED_IDENTICAL_BATCH_RESPONSE`)
- **Deterministic Preflight Abstentions**: `6` (`DETERMINISTIC_PREFLIGHT_ABSTENTION`)
- **Previous Frozen Release Preserved**: `docs/research_refinement/task03i_c_final_release/` remains untouched (`TASK03I_C_EXECUTION_MANIFEST.json` SHA-256 `860900498e6a8f303054ab1b1d3defe86035ca862c65ec303200802d7f8b5434`).
- **Patched Frozen Release**: `docs/research_refinement/task03i_c_final_release_patch/` (`TASK03I_C_EXECUTION_MANIFEST.json` SHA-256 `4b41eb1dcd7c4a032424bf5d04439f03efe1d5b22ea5e1bd17ae11159805917e`).

## 2. Mechanical Corrections Applied

1. **Compatibility-View Canonical Alias Mapping (`backend/services/task03i_c_methodology.py`)**:
   - Audit of the prior release (`task03i_c_final_release/requests/`) identified `860` raw candidate IDs (`beh_...`) leaking into `compatible_image_aliases` and `compatible_command_or_target_aliases` across the 48 frozen payloads (`witness_leaks = 0`).
   - Updated `analyze_task03i_c_constraint_closure` to map raw `h.candidate_id` via `(observed_source_ref, field, operator, value.lower())` in `canonical_registry["canonical_candidates"]` to its authorized canonical `Cxx` alias and filter `observation_compatibility_views` strictly to `auth_aliases` (`candidate_alias_to_id.keys()`).
   - Post-patch verification across all 48 frozen payloads: `checked_payloads = 48`, `alias_mismatches = 0`, `witness_leaks = 0`.
   - Context budgets legitimately decreased because canonical aliases (`Cxx`) are shorter than raw `beh_...` IDs: `max_buffered_tokens` changed from `6334` to `5800` (`min_buffered_tokens = 2270`, `all_budget_safe = true`).

2. **Pre-Dispatch Frozen Directory & Reuse Source Validation (`scripts/run_task03i_final_benchmark.py`)**:
   - `validate_all_cells_pre_dispatch` now requires `requests/`, `registries/`, and `alias_maps/` to exist with the exact 48 `.json` filenames and matching SHA-256 hashes.
   - `REUSED_IDENTICAL_BATCH_RESPONSE` cells are validated to reference an earlier (`src_idx < idx`) `NEW_LIVE_REQUEST` cell with identical `request_payload_sha256` and `alias_map_sha256`.

3. **Dispatch Journal & Cumulative Budget Hardening (`execute_or_resume`)**:
   - Every journal line in `TASK03I_C_DISPATCH_JOURNAL.jsonl` is validated against expected `NEW_LIVE_REQUEST` keys, `request_sha256`, and `cache_file`.
   - Rejects duplicate `DISPATCH_STARTED`, `DISPATCH_COMPLETED` without `DISPATCH_STARTED`, `DISPATCH_COMPLETED` with a missing or mismatched response file (`COMPLETED_JOURNAL_MISSING_RESPONSE`), and uncertain in-flight `DISPATCH_STARTED` entries.
   - Enforces the cumulative unique inference budget across `execute` + `resume` (`initial_executed + live_calls_made >= max_live`).

4. **Finalizer Lock, Artifact Identity, Accounting & KG Attribution (`finalize_task03i_run`)**:
   - Acquires an exclusive `.run.lock` (or respects `_lock_held=True` when invoked from `execute_or_resume`).
   - Enforces exact expected sets in `checkpoints/` and `responses/` (rejecting foreign/extra artifacts).
   - Separates `positive_cases_compiled_valid` from `positive_cases_replayed`, validates no duplicate `event_id` in `sied_v1_traces`, reconciles `tp + fp + tn + fn` against `EVALUATED` ledger entries excluding `UNKNOWN`, and includes `variant_kind` in `TASK03I_C_COMPLETE_EVENT_LEDGER.csv`.
   - Exports `TASK03I_C_GENERALIZATION_METRICS.csv`, `TASK03I_C_BENIGN_ROBUSTNESS.csv`, and `TASK03I_C_HISTORICAL_MILESTONES.csv`, and reports per-config `reused_identical_batch` and total unique inference cost.
   - Derives `representative_graph_origin` from each representative candidate's own `reference_knowledge_id` origin, and `compiled_graph_origin` / `graph_exclusive_compiled` from `final_spec_dict["selection_conditions"]` actual `evidence_ids` and `attrs` attribution (`GRAPH_ONLY`).

## 3. Artifact Hashes (SHA-256)

- `task03i_c_final_release/TASK03I_C_EXECUTION_MANIFEST.json` (untouched): `860900498e6a8f303054ab1b1d3defe86035ca862c65ec303200802d7f8b5434`
- `task03i_c_final_release_patch/TASK03I_C_EXECUTION_MANIFEST.json`: `4b41eb1dcd7c4a032424bf5d04439f03efe1d5b22ea5e1bd17ae11159805917e`
- `task03i_c_final_release_patch/TASK03I_C_DISPATCH_PLAN.json`: `3c8ea4e32fbac5ca105655c5df1c999f50fe1cd8e245b03e610f6b7934207b27`
- `task03i_c_final_release_patch/TASK03I_C_CONTEXT_BUDGET_REPORT.json`: `bcd5dc2156c70c1a912a8368257307236a6686f9f1db41693278f5053c4f1a3b`
- `task03i_c_final_release_patch/TASK03I_C_CANDIDATE_DELTA.csv`: `1df9f2e1bfb93c2a25bc0ee483d130645b2010087116bc926088ed8a94c01f7d`
- `task03i_c_final_release_patch/TASK03I_C_OFFLINE_FEASIBILITY_MATRIX.csv`: `975c633bf4c890a457c049012beca863a15cf1c3160436bd05965ff8e0246108`
- `backend/services/task03i_c_methodology.py`: `c8a72ef5a372685b413377582634c7a2900c3eed493f4c2769f14ab96aeac982`
- `scripts/run_task03i_final_benchmark.py`: `476d420f6906e7199e20b1ea51060585a79a16376c7bbb22603315107105283f`

## 4. Verification Summary

- `.\.venv\Scripts\python.exe -m scripts.run_task03i_final_benchmark --mode preflight` -> `TASK03I_FINAL_PREFLIGHT_OK` (`new_live=38`, `reused_batch=4`, `det_abstain=6`, `additional_llm=0`).
- `.\.venv\Scripts\python.exe -m pytest tests/unit/test_task03i_c_final_release.py tests/unit/test_task03i_a_behavioral_coverage.py tests/unit/test_task03i_b_extraction_and_safeguards.py -v` -> `14 passed in 31.78s` (raw output in `raw_pytest_output.txt`).
