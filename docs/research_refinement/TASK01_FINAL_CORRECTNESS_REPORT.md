# SIGMAGEN — Task 01 Final Correctness Report

**Status:** `TASK01_FINAL_ACCEPTANCE_READY`  
**Live Inference Executed:** `0` (Offline regression & frozen V3/Gate 4 evaluation only; Gate 5 `SIGMAGEN_FINAL_SCIENTIFIC_FREEZE.zip` SHA-256 `cd71857ca67bd15e21cf51092f4fda51f5d5c7e8e8a9885be96b98d708b203f7` unchanged).

---

## 1. Confirmed Defects Corrected

1. **Narrative Verification ([task01_semantic_refinement.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/task01_semantic_refinement.py)):**
   - Removed promotion of token presence to `SUPPORTED_BY_EVIDENCE`; token presence is strictly screening (`TOKENS_IN_EVIDENCE` / `MISSING_TOKENS` / `NO_TECHNICAL_TOKENS`).
   - Free-text assertions remain `UNVERIFIED_CLAIM` unless verified by an explicit claim-level mechanism with `source_provenance`.
   - Removed hardcoded `.invalid` / maliciousness condition; `CONTRADICTED_BY_EVIDENCE` requires explicit contradictory evidence and `source_provenance`.
2. **Objective Consistency ([task01_semantic_refinement.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/task01_semantic_refinement.py)):**
   - Any unresolved mandatory claim (including claims without extractable technical tokens) now sets `blocks_compilation = True` (`PENDING_REVIEW`).
   - Replaced unrestricted substring matching with `_typed_predicate_matches_token` (flag-boundary, executable-basename, and domain-suffix compatibility).
   - Removed silent downgrading of free-text objective clauses into `contextual_notes`.
3. **Canonicalization Correctness ([task01_semantic_refinement.py](file:///c:/CT502H/thesis-cti/backend/detection_spec/task01_semantic_refinement.py)):**
   - Removed blind `equiv_ok = True` fallback for `>10` predicates; always verifies structural DNF set equality AND reparsed AST DNF equality (`_ast_to_dnf(parse_condition(canon_cond))`), plus truth-table check when `<= 10`.
   - Never assumes `platform == "windows"` when `platform` is missing (`UNCHANGED_UNSUPPORTED_EQUIVALENCE`).
   - Preserves `original_branch_witnesses`, `original_selection_ids`, and all `evidence_ids`, and revalidates via `DetectionSpecValidator`.

---

## 2. Offline Regression Test Results

- Command: `$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe -m pytest tests/unit/test_task01_semantic_refinements.py -v`
- Result: **4 passed in 0.53s** (`0` failed, `0` skipped) across [test_task01_semantic_refinements.py](file:///c:/CT502H/thesis-cti/tests/unit/test_task01_semantic_refinements.py), verifying mixed supported/unverified claims, token screening vs `UNVERIFIED_CLAIM`, explicit provenance contradictions, missing/non-Windows platforms, `>10` canonical predicates (`12` predicates), branch witness preservation, and Gate 5 archive hash immutability.

---

## 3. Offline Before / After Evaluation (`scripts/run_task01_offline_eval.py`)

Full CSV: [TASK01_OFFLINE_COMPARISON.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK01_OFFLINE_COMPARISON.csv) | Traces & Event-Level Replay: [TASK01_VERIFICATION_TRACES.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/TASK01_VERIFICATION_TRACES.json)

| Case | Arm | Before | After | Mismatch | Unsupported Req | Unverified Narr | Orig → Canon (Branches) | Replay Equiv | Compiled Canonical YAML |
| :--- | :---: | :--- | :--- | :---: | :--- | :---: | :---: | :---: | :--- |
| `pub_05_splunk_schtasks` | **M2** | `SUCCEEDED` | `BLOCKED_OBJECTIVE_OVERCLAIM_PENDING_REVIEW` | `True` | `/TN\|/TR` | `3` | `2 → 2` (`1 → 1`) | `N/A` | `NOT_COMPILED` |
| `pub_05_splunk_schtasks` | **M3** | `SUCCEEDED` | `BLOCKED_OBJECTIVE_OVERCLAIM_PENDING_REVIEW` | `True` | `/TN\|/TR` | `3` | `2 → 2` (`1 → 1`) | `N/A` | `NOT_COMPILED` |
| `syn_01_certutil_decode` | **M2** | `SUCCEEDED` | `SUCCEEDED_CANONICALIZED` | `False` | `-` | `3` | `4 → 2` (`2 → 1`) | `True` | [TASK01_syn_01_certutil_decode_M2_CANONICAL.yml](file:///c:/CT502H/thesis-cti/docs/research_refinement/compiled_rules/TASK01_syn_01_certutil_decode_M2_CANONICAL.yml) |
| `syn_01_certutil_decode` | **M3** | `SUCCEEDED` | `SUCCEEDED_CANONICALIZED` | `False` | `-` | `3` | `4 → 2` (`2 → 1`) | `True` | [TASK01_syn_01_certutil_decode_M3_CANONICAL.yml](file:///c:/CT502H/thesis-cti/docs/research_refinement/compiled_rules/TASK01_syn_01_certutil_decode_M3_CANONICAL.yml) |
| `syn_06_dns_dga_beacon` | **M2** | `EMPTY_REGISTRY_ABSTENTION` | `EMPTY_REGISTRY_ABSTENTION` | `False` | `-` | `3` | `0 → 0` (`0 → 0`) | `N/A` | `NOT_COMPILED` |
| `syn_06_dns_dga_beacon` | **M3** | `EMPTY_REGISTRY_ABSTENTION` | `EMPTY_REGISTRY_ABSTENTION` | `False` | `-` | `3` | `0 → 0` (`0 → 0`) | `N/A` | `NOT_COMPILED` |

- **Coverage Change:** Compiled coverage on frozen V3/Gate 4 decisions is now `2/6` (`SYN01` M2 & M3) because **both** `PUB05 M2` and `PUB05 M3` free-text objectives asserted `/TN` and `/TR` parameters not present in the compiled detection logic (`BLOCKED_OBJECTIVE_OVERCLAIM_PENDING_REVIEW`). No detection metrics are calculated for blocked/uncompiled rules.
