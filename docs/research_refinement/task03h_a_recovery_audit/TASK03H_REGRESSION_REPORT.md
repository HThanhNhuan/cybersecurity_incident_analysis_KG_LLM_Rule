# SIGMAGEN — TASK 03H-A OFFLINE RECOVERY & REGRESSION REPORT

## 1. Executive Summary

Task 03H-A completed offline diagnosis, versioned P11 claim normalization, P12 verification-guided feedback design, and retrospective semantic correctness auditing across all 48 cells with **zero additional LLM inference** (`additional_llm_inference_executed = 0`) and **bit-for-bit preservation** of the Task 03G manifest (`50acdc2519d2e20f057d692b70d6aade1555ba0e2d2d77390fc1217b20f7ac50`), original runner, raw responses, and checkpoints.

| Configuration (15 Positive Cases) | Task 03G First-Pass | Task 03H-A Offline Reprocessed (P11) | Delta |
| :--- | :---: | :---: | :---: |
| **`M2_A`** | 10/15 (66.67%) | **11/15 (73.33%)** | +1 (`pub_03`) |
| **`M3`** | 11/15 (73.33%) | **12/15 (80.00%)** | +1 (`syn_05`) |
| **`M2_B`** | 10/15 (66.67%) | **11/15 (73.33%)** | +1 (`pub_02`) |

All **31/31** previously successful cells retained `SUCCEEDED` under Task 03H offline reprocessing.

---

## 2. Failure Root-Cause Breakdown (14 Unsuccessful Positive Cells)

- **`CLAIM_SERIALIZATION_OR_NORMALIZATION_MISMATCH` (3 cells — recovered offline via P11):** `pub_02__M2_B`, `pub_03__M2_A`, `syn_05__M3` (outer quote delimiters `'...'` / `"..."` and escaped backslashes `\\\\` in `required_detection_claims`).
- **`MISSING_MANDATORY_COMPANION_PREDICATE` (1 cell — eligible for Task 03H-B):** `pub_06__M2_B` (missing same-observation `Image` predicate).
- **`INVALID_PREDICATE_GROUPING` (1 cell — eligible for Task 03H-B):** `syn_07__M3` (branch 0 lacked `Image` companion).
- **`LLM_ABSTENTION_DESPITE_FEASIBLE_CANDIDATES` (1 cell — eligible for Task 03H-B):** `syn_07__M2_A`.
- **`UNSUPPORTED_DETECTION_OBJECTIVE` (2 cells — eligible for Task 03H-B):** `pub_07__M2_A` (omitted `-exec` despite registry availability), `syn_04__M2_B` (objective named `lsass.exe` while selection used `lsass.dmp`).
- **`GENUINE_EVIDENCE_INSUFFICIENCY` (3 cells — ineligible):** `pub_04` (`M2_A`, `M3`, `M2_B`: lacks `CommandLine`/target predicate in `process_creation`).
- **`UNSUPPORTED_TELEMETRY_SEMANTICS` (3 cells — ineligible):** `syn_06` (`M2_A`, `M3`, `M2_B`: `EMPTY_DNS_REGISTRY`).

---

## 3. Retrospective Semantic Correctness Audit (31 Successful Cells)

- **Syntactic Validity & Evidence Grounding:** `31/31` `VALID` and `GROUNDED_C0_AND_VERIFIED`.
- **Incident-Objective Semantic Correctness:** `24/31` `ALIGNED`; `7/31` `OVERLY_BROAD_OR_UNDERCONSTRAINED` (e.g., `pub_02__M3`, `pub_07__M3`, `syn_02`).
- **Behavioral Effectiveness (Controlled Replay):** `10/31` `EFFECTIVE`, `8/31` `PARTIAL_OR_IMPRECISE_DETECTION`, `2/31` `ZERO_RECALL_ON_ATTACK_EVENTS` (`pub_05__M2_A`, `syn_07__M2_B`), `11/31` `NOT_EVALUATED` (`TP + FN == 0`).

---

## 4. Regression Testing

- **Suite:** `tests/unit/test_task03h_a_recovery.py`, `test_task03g_postrun_finalizer.py`, `test_task03g_closure.py`, `test_task03g_patch.py`, `test_task03g_gate1.py` -> **15 passed in 32.54s** ([raw_pytest_output.txt](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_a_recovery_audit/raw_pytest_output.txt)).

**Status:** `TASK03H_A_RECOVERY_AUDIT_RESULTS_READY`
