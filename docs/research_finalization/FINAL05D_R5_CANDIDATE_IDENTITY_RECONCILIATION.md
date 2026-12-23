# FINAL05D-R5 Candidate Identity Reconciliation

## 1. Identity Chain in Frozen E2 Artifacts
1. **Canonical Candidate ID** (`registries/{case}__M3.json`): e.g. `canon_8d044049d917` (`Image endswith \bitsadmin.exe`), `canon_36f4bcb06530` (`CommandLine contains transfer`).
2. **Representative & Original Candidate IDs** (`registries/{case}__M3.json`): `representative_candidate_id` (`beh_c08e9e1ae3e4`) and `original_candidate_ids[]`.
3. **Model Candidate Alias** (`alias_maps/{case}__M3.json`): `candidate_alias_to_id` maps `C03 -> beh_c08e9e1ae3e4`, `C02 -> beh_c6a6f38a886c`, `C01 -> beh_5ee13671cbd1`.
4. **Selected Model Aliases** (`responses/*.json` -> `content.selected_aliases`): resolved through `candidate_alias_to_id` to `model_selected_original_ids` and matched against `representative_candidate_id` / `original_candidate_ids` to yield `model_selected_canonical_ids`.
5. **Final Compiled Selection ID** (`checkpoints/{case}__M3.json` -> `result.final_spec_dict.selection_conditions[].selection_id`): e.g. `can_be75247d75`, `can_b78fde6c5f`, generated deterministically during compilation and matched to `compiled_canonical_ids` via `(field, operator, value)`.

## 2. Presentation Separation
- Model selection (`Selected by Historical Model` / `Not Selected by Model` / `Selection Not Recorded`) is derived strictly from `model_selected_canonical_ids` + `response_recorded`, never inferred from compilation.
- Compilation (`Compiled Predicate`) is derived strictly from `compiled_canonical_ids`.
