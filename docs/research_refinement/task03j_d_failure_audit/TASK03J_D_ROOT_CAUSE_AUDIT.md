# TASK 03J-D — Root Cause Audit of Task 03J-C Behavioral Verification Failures

- **Frozen Task 03J-C Manifest**: `e1a179a32999cd3172d61a25a944bdd3342846b79191609a2edba3b7d530f803`
- **Additional LLM Inference Executed**: `0`
- **Preserved First-Pass Outcomes**: `19 SUCCEEDED` (`M2_A=5/15`, `M3=6/15`, `M2_B=8/15`), `19 BEHAVIORAL_VERIFICATION_REJECTED`, `9 DETERMINISTIC_PREFLIGHT_ABSTENTION`, `1 ABSTAINED` (`pub_06__M2_A`).

## 1. Exact Root-Cause Classification of All 8 Observed Violation Categories

1. **`SELECTED_MATERIALIZED_PREDICATE_MISMATCH` + `BRANCH_LOCAL_CLAIM_WRONG_BRANCH` + `GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH`** (`5` cells: `syn_01__M2_A`, `syn_02__M2_B`, `syn_03__M2_A/M3/M2_B`):
   - **Classification**: **Verifier Implementation Defect**.
   - **Cause**: In `verify_task03j_a_behavioral_completeness`, `sel_by_pred[(field, operator, value)] = sid` overwrote earlier observations' `selection_id`s whenever two observations shared the same `(field, operator, value)` triple (e.g., `obs-syn03_gen_01` `C06` `\regsvr32.exe` overwritten by `obs-syn03_gen_02` `C12` `\regsvr32.exe`). As a result, `C06` mapped to branch 1's `selection_id`, triggering false `BRANCH_LOCAL_CLAIM_WRONG_BRANCH`, `SELECTED_MATERIALIZED_PREDICATE_MISMATCH`, and `GLOBAL_REQUIREMENT_OMITTED_IN_BRANCH` errors.

2. **`INVALID_MODEL_REFERENCE_ID`** (`9` cells across `pub_05`, `syn_01`, `syn_02`, `syn_04`, `syn_05`, `syn_07`):
   - **Classification**: **Unambiguous Representation / Prompt-Verifier Mismatch**.
   - **Cause**: The prompt's `reference_guidance` array exposes 1-based `"rank": 1..12` (not `"evidence_id"` such as `"relationship--..."`). Models faithfully cited `"1"`, `"2"`, ..., `"12"`, which the verifier rejected because `auth_ref_ids` checked only `evidence_id`.

3. **`INVALID_REQUIREMENT_COVERAGE_ALIASES:<rid>:[]`** (`7` cells across `pub_03`, `pub_06`, `syn_02`, `syn_05`):
   - **Classification**: **Verifier Implementation Defect**.
   - **Cause**: Models explicitly declared `REQ_02` in `unsupported_or_unresolved_requirements` and reported `{"requirement_id": "REQ_02", "candidate_aliases": []}` in `requirement_coverage_claims`, which the verifier rejected because it required `candidate_aliases` to be non-empty even for declared unsupported requirements.

4. **`MISSING_GLOBAL_REQUIREMENT:REQ_02:HKLM\...\Run\Updater`** (`pub_06__M2_B`, `pub_06__M3`):
   - **Classification**: **Genuine Behavioral / Candidate-Extraction Limitation**.
   - **Cause**: The deterministic extractor flagged the specific value `\Updater` as `GLOBAL_REQUIRED`, whereas the canonical candidate registry only grounds the parent Run key prefix.

5. **`REQUIREMENT_COVERAGE_SEMANTIC_MISMATCH:REQ_01:['C04']` + `MISSING_GLOBAL_REQUIREMENT:REQ_01:startup`** (`syn_07__M2_A/M3/M2_B`):
   - **Classification**: **Representation Defect on `file_event` + Genuine Partial-Observation Limitation**.
   - **Cause**: `startup` was extracted as `role="ACTION"` (which `map_requirements_to_candidates` restricts to `CommandLine`), whereas `syn_07` is a `file_event` case with `TargetFilename contains \Start Menu\Programs\Startup\`. Independently, `obs-syn07_gen_01` (`wscript.exe`) lacks an `Image` candidate.

6. **`OBJECTIVE_OVERCLAIM:['-line']`** (`syn_02__M3`):
   - **Classification**: **Tokenizer Artifact** (`"command-line"` in `detection_objective` tokenized as `"-line"`).

## 2. Offline Diagnostic Re-Verification (`task03j_d_failure_audit.py`)

Fixing **only** (1) observation-aware `selection_id` mapping, (2) exposed `rank` reference IDs, and (3) empty `candidate_aliases: []` for declared unsupported requirements (while preserving original selections, DNF, C0, and behavioral requirements) recovers `9/19` rejected cells offline (`M2_A: +4 -> 9/15`, `M3: +2 -> 8/15`, `M2_B: +3 -> 11/15`), while `10/19` remain rejected (`syn_03` `.dll`/`.sct` branch-local omissions, `syn_07` `file_event` role + partial scope, `pub_06` `\Updater`, `syn_02__M3` `"-line"`). See [TASK03J_D_19_REJECTED_CELL_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_d_failure_audit/TASK03J_D_19_REJECTED_CELL_AUDIT.csv) and [TASK03J_D_OFFLINE_RECOVERY_ASSESSMENT.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_d_failure_audit/TASK03J_D_OFFLINE_RECOVERY_ASSESSMENT.csv).

## 3. Audit of 19 Successful Cells

All `19` successful cells are documented in [TASK03J_D_19_SUCCESSFUL_CELL_SEMANTIC_AUDIT.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03j_d_failure_audit/TASK03J_D_19_SUCCESSFUL_CELL_SEMANTIC_AUDIT.csv) with `researcher_semantic_acceptance = PENDING_RESEARCHER_REVIEW`. Conditional precision across all 3 configurations is `100%` (`FP = 0` on replay), though `syn_04` (`M2_A`, `M2_B`) still misses non-procdump LSASS dumpers (`1 FN`), `pub_03__M3` is an explicit partial-scope `/d` rule (`TN=0, TP=0`), and compact 2-predicate rules (`pub_01`, `pub_02`, `pub_05`) carry benign utility FP risk (`M3` benign `2/4 = 50%`, `M2_B` benign `3/8 = 37.5%`).
