# SIGMAGEN — TASK 03E METHODOLOGY CHANGELOG

| Component | Baseline (`task02_kg_refinement_v1` / `C0 V2` / `Task 03C`) | Task 03E (`task03e_recovery_v1`) | Preserves Grounding / Fail-Closed? |
| :--- | :--- | :--- | :--- |
| **CLI & Extension Extraction** | `/{2,}` flags only; extensions extracted after URL sanitization | Added `/{1}` / `-{1}` flags, pre-sanitization `.dll`/`.hta`/`.sct` & `https?://`, corroborated 2-gram subcommands | Yes (`_token_entailed_in_field` + literal ref support required) |
| **Executable Matching** | Exact `exe_name` (`procdump.exe`) substring in ref | Word-boundary `exe_stem` (`len >= 4`) + `exe_name` | Yes (no generic tokens; must be entailed by `Image`) |
| **Candidate Registry** | Duplicate `(predicate, ref_id)` records exposed directly | Semantic deduplication (`canonical_candidate_id`) preserving all flat/graph refs | Yes (never merges different operators, logsources, or `MUST_PAIR` reqs) |
| **Feasibility Gate** | Single binary check in Task 03D | 4-level gate: `structural`, `grounding`, `objective`, `complete_c0` | Yes (does not bypass `C0` or force rules) |
| **C0 Objective Check** | Literal substring `tok in obj_text` (`powershell.exe` failed `"PowerShell"`) | Boundary-aware basename stem (`len > 8` `.exe`) & trailing path segment (`len >= 5`) | Yes (unrelated executables/paths still rejected) |
| **Claim Reconciliation** | `Cxx` aliases + `_extract_indicator_tokens` | Added exact `Field operator value` verification across all DNF branches | Yes (still screens `detection_objective` for overclaims) |
