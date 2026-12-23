# SIGMAGEN — TASK 03I-B IMPLEMENTATION REPORT
## Generalizable Evidence-Grounded Candidate Extraction & Constraint-Aware Selection Recovery

## 1. Executive Summary

Task 03I-B implemented generalizable typed behavioral candidate extraction ([task03i_b_extraction.py](file:///c:/CT502H/thesis-cti/backend/services/task03i_b_extraction.py)) and hardened constraint closure ([task03i_constraint_closure.py](file:///c:/CT502H/thesis-cti/backend/services/task03i_constraint_closure.py)) and behavioral coverage ([task03i_behavioral_coverage.py](file:///c:/CT502H/thesis-cti/backend/services/task03i_behavioral_coverage.py)) with **zero additional LLM inference** (`additional_llm_inference_executed = 0`) and **bit-for-bit preservation** of all frozen historical modules and artifacts.

| Metric (15 Positive Cases per Config) | `M2_A` (Before -> After) | `M3` (Before -> After) | `M2_B` (Before -> After) |
| :--- | :---: | :---: | :---: |
| **Complete C0 Feasibility** | 13/15 -> **13/15 (86.67%)** | 13/15 -> **13/15 (86.67%)** | 13/15 -> **13/15 (86.67%)** |
| **Direct Downstream Compilation Eligibility** | 13/15 -> **13/15 (86.67%)** | 13/15 -> **13/15 (86.67%)** | 13/15 -> **13/15 (86.67%)** |
| **Full Shared-Path Witness Eligibility** | 10/15 -> **11/15 (73.33%)** | 10/15 -> **11/15 (73.33%)** | 10/15 -> **11/15 (73.33%)** |
| **Joint Core Requirements Candidate-Supported** | 11/15 -> **12/15 (80.00%)** | 11/15 -> **12/15 (80.00%)** | 11/15 -> **12/15 (80.00%)** |
| **`SYN08` Control Preservation** | `EMPTY_REGISTRY` | `EMPTY_REGISTRY` | `EMPTY_REGISTRY` |

---

## 2. Information-Loss Mechanism & Generalizable Fix

- **Root Cause Verified (`syn_04_lsass_procdump`):** In frozen `task03e_recovery.py`, `file_markers` extracted `.dll|hta|sct|vbs|ps1|bat|dmp` but omitted `.exe`, so target/argument executables in `CommandLine` (e.g., `lsass.exe` in `procdump.exe -ma lsass.exe C:\Temp\lsass.dmp`, corroborated by `relationship--e40421c6`, `relationship--c948f964`, and `AN1030`) were never extracted.
- **Generalizable Solution (`build_task03i_b_candidates`):** Distinguishes actor identity (`Image` -> `endswith \<exe>`) from target/argument executable identity (`CommandLine` argument position excluding `obs_exe`, -> `contains <exe>`) using field and contextual argument-position roles, with **zero executable-name exceptions**.
- **Remaining Limitations Preserved:** `pub_04` (`dns_query` single-event telemetry lacks `QueryName` reference support) and `syn_06` (DNS statistical/DGA semantics unsupported) remain genuine ceilings; `pub_08` (`tmp12345.dll`) and `syn_03` (`scrobj.dll`) remain generalized to `.dll`/`.sct` because literal case-specific DLL names are absent from reference guidance.

---

## 3. Deliverables

- [TASK03I_B_CANDIDATE_DELTA.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_b_candidate_recovery/TASK03I_B_CANDIDATE_DELTA.csv)
- [TASK03I_B_EVIDENCE_LINEAGE.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_b_candidate_recovery/TASK03I_B_EVIDENCE_LINEAGE.json)
- [TASK03I_B_OFFLINE_FEASIBILITY_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_b_candidate_recovery/TASK03I_B_OFFLINE_FEASIBILITY_MATRIX.csv)
- [TASK03I_B_REQUIREMENT_COVERAGE_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_b_candidate_recovery/TASK03I_B_REQUIREMENT_COVERAGE_MATRIX.csv)
- [TASK03I_B_EXPERIMENT_PROTOCOL_PROPOSAL.md](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_b_candidate_recovery/TASK03I_B_EXPERIMENT_PROTOCOL_PROPOSAL.md)
- [TASK03I_B_FROZEN_INTEGRITY_REPORT.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03i_b_candidate_recovery/TASK03I_B_FROZEN_INTEGRITY_REPORT.json)

**Status:** `TASK03I_B_OFFLINE_RECOVERY_RESULTS_READY`
