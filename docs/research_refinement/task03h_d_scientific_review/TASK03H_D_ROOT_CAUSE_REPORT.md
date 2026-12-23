# SIGMAGEN — TASK 03H-D POST-REVISION ROOT CAUSE REPORT

## 1. Executive Summary

Task 03H-C completed all **48/48** checkpoints and **5/5** revision requests with zero transport errors, achieving **12/15 (80.00%)** generation coverage across all three configurations (`M2_A`, `M3`, `M2_B`) and **80.00%** conditional F1 on `M3`. However, **2/3** of the remaining abstentions (`syn_07__M3` and `pub_07__M2_A`) are **false abstentions** caused by model misinterpretation rather than genuine evidence absence, while `syn_04__M2_B` reflects a genuine target-predicate absence in the candidate registry.

---

## 2. P15 — Abstention Root-Cause Audit ([TASK03H_D_ABSTENTION_AUDIT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_d_scientific_review/TASK03H_D_ABSTENTION_AUDIT.json))

1. **`syn_07_startup_folder_drop__M3` — `FALSE_ABSTENTION_CONTRADICTED_BY_REGISTRY`:**
   - **Model Assertion:** Claimed `obs-syn07_gen_02` lacks required companion fields for `C02` (`Image endswith \powershell.exe`).
   - **Registry Fact:** `obs-syn07_gen_02` contains `C02` (`Image endswith \powershell.exe`), `C03` (`TargetFilename contains .bat`), and `C04` (`TargetFilename contains \Start Menu\Programs\Startup\`). The model over-generalized branch-0 `NO_COMPATIBLE_COMPANION_IN_OBSERVATION` (`obs-syn07_gen_01`) into global registry infeasibility.
2. **`pub_07_splunk_encoded_powershell__M2_A` — `FALSE_ABSTENTION_UNSUPPORTED_CASE_SENSITIVITY_ASSUMPTION`:**
   - **Model Assertion:** Claimed `-Exec` requires case-sensitive matching and rejected lowercase `-exec` (`C02`).
   - **Evaluator/Sigma Fact:** Windows Sigma `contains` (without `|cased`) and `PredicateOperator.CONTAINS` in `predicate_evaluator.py` are **case-insensitive**, and `verify_task03g_c0` / `audit_objective_predicate_consistency` match `-Exec` against `-exec` case-insensitively.
3. **`syn_04_lsass_procdump__M2_B` — `GENUINE_TARGET_PREDICATE_ABSENCE_IN_REGISTRY`:**
   - **Model Assertion:** No grounded candidate matches target process `lsass.exe` (only `lsass.dmp` / `.dmp` / `-ma` / `procdump.exe` exist).
   - **Registry Fact:** Confirmed. The `process_creation` candidate registry contains `CommandLine contains lsass.dmp`, not `lsass.exe`.

---

## 3. P16 — Retrospective Semantic Correctness (36 Compiled Cells)

Using [TASK03H_D_SEMANTIC_CORRECTNESS_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_d_scientific_review/TASK03H_D_SEMANTIC_CORRECTNESS_MATRIX.csv) (never defaulting to `ALIGNED`):
- **`M2_A` (12 compiled):** `6` `ALIGNED_WITH_CORE_INCIDENT_BEHAVIOR`, `2` `PARTIAL_SCOPE_SUPPORTED`, `1` `OVERLY_BROAD_OR_UNDERCONSTRAINED`, `1` `OVERLY_NARROW_OR_OVERSPECIFIC`, `2` `PENDING_RESEARCHER_REVIEW` (`pub_08`, `syn_03`).
- **`M3` (12 compiled):** `6` `ALIGNED_WITH_CORE_INCIDENT_BEHAVIOR`, `4` `OVERLY_BROAD_OR_UNDERCONSTRAINED` (`pub_02`, `pub_07`, `syn_02`, `syn_04`), `2` `PENDING_RESEARCHER_REVIEW` (`pub_08`, `syn_03`).
- **`M2_B` (12 compiled):** `8` `ALIGNED_WITH_CORE_INCIDENT_BEHAVIOR`, `1` `PARTIAL_SCOPE_SUPPORTED` (`syn_07`), `1` `OVERLY_BROAD_OR_UNDERCONSTRAINED` (`syn_02`), `2` `PENDING_RESEARCHER_REVIEW` (`pub_08`, `syn_03`).
- **Complete 15-case M3 Researcher Worksheet:** [TASK03H_D_M3_RESEARCHER_REVIEW.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_d_scientific_review/TASK03H_D_M3_RESEARCHER_REVIEW.csv).
