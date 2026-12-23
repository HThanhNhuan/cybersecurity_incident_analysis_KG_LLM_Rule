# SIGMAGEN — TASK 03D MINIMAL GENERALIZABLE CORRECTION PLAN

All corrections below are **proposals only** (zero code modified, zero LLM calls executed). None weaken `C0 V2` pairing/entailment rules, introduce case-specific rules, or optimize against evaluation labels.

---

## Correction 1: Generic GSEL Behavioral Token & Extension-Marker Extraction
- **Root Cause & Evidence:** `extract_cli_tokens_contextual` (`task02_kg_refinement.py`) misses 1-char CLI flags (`/s`, `/u`, `/y`), script/library extension markers (`.hta`, `.sct`, `.dll`, `.vbs`, `.ps1`) when reference text states the extension/technique rather than the synthetic filename, and multi-token utility subcommands (`advfirewall firewall`, `add rule`). Consequently, 6 positive cases (`PUB01`, `PUB02`, `PUB08`, `SYN02`, `SYN03`, `SYN04`) collapse to 1 unique predicate and fail `C0 V2` `MUST_PAIR`.
- **Affected Cases:** `PUB01`, `PUB02`, `PUB03`, `SYN02`, `SYN03`, `SYN04`, `PUB08` (up to 7 positive cases).
- **Affected Files:** `backend/services/task02_kg_refinement.py` (`extract_cli_tokens_contextual` / `build_task02_candidates`), `backend/detection_spec/gsel_v2.py` (only if kept synchronized).
- **Requires New LLM Inference:** Yes (expanded candidate registries change serialized prompts).
- **Changes Research Methodology:** No (preserves `observed entailment` + `literal reference support` + `C0 V2` `MUST_PAIR` unchanged).
- **Risks:** Extension-only tokens (e.g., `.dll` in `CommandLine`) or 1-char flags (`/s`, `/u`) are broader than full filenames; `C0 V2` `MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION` mitigates standalone FP risk, though benign admin usage with the same flags/extensions may trigger FPs.
- **Expected Scope:** Restores candidate feasibility (`>=2` paired predicates) for CLI-flag, subcommand, and extension-based process-creation cases.

## Correction 2: Normalized Stem/Token Matching in `C0 V2` Objective Compatibility
- **Root Cause & Evidence:** `verify_gsel_v2_spec_with_c0_v2` (`typed_predicate_grounding_c0_v2.py` lines 535–540) checks exact substring `tok in obj_text` where `tok` includes `.exe` (`powershell.exe`) or backslashes (`\start menu\programs\startup\`), rejecting `PUB07` (`"PowerShell"` in `detection_objective`) and `SYN07` (`"Startup folder"` in `ticket["description"]`).
- **Affected Cases:** `PUB07`, `SYN07` (and `PUB06` if paired with `Image`).
- **Affected Files:** `backend/detection_spec/typed_predicate_grounding_c0_v2.py` (strip `.exe` stem / path delimiters when checking lexical overlap with `obj_text`, while keeping `branch_support` and `MUST_PAIR` intact).
- **Requires New LLM Inference:** No for offline reprocessing of `PUB07` (already selected all 3 valid predicates!).
- **Changes Research Methodology:** Minor refinement to `C0 V2` lexical objective-compatibility check; does not relax entailment or `MUST_PAIR`.
- **Risks:** Very low if restricted to executable basename stems (`len >= 4`, e.g., `powershell`) and normalized path segments (`startup`).

## Correction 3: Task 01 Objective Screening for Unquoted/Multi-Word `CommandLine` Values
- **Root Cause & Evidence:** `SYN05` `M2_B` failed `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` because `"CommandLine contains 'Shadowcopy Delete'"` had no CLI flag or `.exe` token for `_extract_indicator_tokens`.
- **Affected Cases:** `SYN05` (`M2_B`).
- **Affected Files:** `backend/detection_spec/task03_claim_reconciliation.py` (parse structured `Field operator 'value'` or `Field operator value` claims against `selection_conditions` + DNF branches, just like `Cxx` aliases!).
- **Requires New LLM Inference:** No (offline reconciliation only).
- **Changes Research Methodology:** No; strictly verifies the exact `Field operator value` against DNF branches.
- **Risks:** None (only accepts claims that match actual selected predicates across all DNF branches).

## Correction 4: Early-Return Graph Provenance Accounting Fix
- **Root Cause & Evidence:** `_evaluate_cell_downstream` in `scripts/run_task03c_full_benchmark.py` computed `graph_provenance` after early returns, masking `1` selected `GRAPH_DISCOVERED` predicate in each of `PUB01 M3`, `SYN02 M3`, and `SYN07 M3`.
- **Affected Cases:** `PUB01 M3`, `SYN02 M3`, `SYN07 M3`.
- **Affected Files:** `scripts/run_task03c_full_benchmark.py`.
- **Requires New LLM Inference:** No.
- **Changes Research Methodology:** No (metrics accounting fix only).
- **Risks:** None.

---

**Status:** `TASK03D_ROOT_CAUSE_AUDIT_READY`
