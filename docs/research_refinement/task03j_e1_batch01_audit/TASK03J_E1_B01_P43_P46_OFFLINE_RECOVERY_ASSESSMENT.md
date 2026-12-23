# Task 03J-E1 Batch 01: P43–P46 Offline Recovery Assessment

## Recoverability Classification
All 4 issues (P43–P46) are **implementation-only verifier/tokenizer defects** in `backend/services/task03j_e1_brgdg.py` (no prompt-contract, schema, candidate-extraction, or C0 changes required):
1. **P43 (Disjunctive objective checking):** Update `audit_objective_predicate_consistency_v3` to split explicit disjunctive clauses (`" or "`) so alternative tokens present in separate DNF branches satisfy branch-union coverage (`any(hits >= 1)` across disjuncts while ensuring every DNF branch matches at least one disjunct).
2. **P44 (Model parent-path consistency):** In `verify_task03j_e1_behavioral_completeness`, when `reduced_scope_explicit=True` and `abstention_or_partial_scope_reason` is non-empty, allow `_is_registry_parent_of` in `model_mapped_allowed` for `TARGET` registry requirements, matching the deterministic loop.
3. **P45 (Backslash normalization / namespace):** Normalize escaped backslashes (`\\` -> `\`) before comparing `det_r.source_text_span` vs `ird["source_span"]` and `ticket_text_low` (or separate `MREQ_*` namespace).
4. **P46 (Telemetry-aware objective representation):** Extend `extract_indicator_tokens_v3` and `_typed_predicate_matches_token` to recognize registry paths (`HKLM\...`, `\Run`), Windows folder/target spans (`Startup`), and generic process names (`PowerShell`) across `TargetObject`, `TargetFilename`, and `Image` when grounded in `selection_conditions`.

## Versioning & Reuse Consequence
- Because a verifier patch changes acceptance logic, create an additive `Task 03J-E2` verifier version (`task03j_e2_brgdg_v1`) rather than silently mutating `35e357a10498` in-place.
- Since prompt, schema, and `request_bytes` do NOT change, the **10 Batch 01 raw responses can be safely reprocessed offline** under `Task 03J-E2` (`Additional LLM inference executed = 0`), preserving the 10-call budget already spent!
