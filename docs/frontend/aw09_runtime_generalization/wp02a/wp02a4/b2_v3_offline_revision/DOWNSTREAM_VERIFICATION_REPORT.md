# V3 Offline Revision & Downstream Verification Report

**Stop Gate:** `AW09_WP02A4_B2_V3_OFFLINE_REVISION_NOT_VERIFIED`  
**Evidence Scope:** `INTEGRATION_DIAGNOSTIC_ONLY`  
**Execution Mode:** `OFFLINE_DETERMINISTIC_REVISION_OF_EXTERNAL_DRAFT`  
**Source External Execution Verified:** `true` (`29280990-997a-4756-85dd-c22045df030b`, `req_01m8ztv7rwedqa5syhx779jv97`)  
**Additional External LLM Calls:** `0` | **Scientific Cohort Eligible:** `false`

---

## 1. Baseline Re-Validation vs. R1 Deterministic Revision
- **Baseline Re-Validation:** Reproduced historical Stage 9 **100%** (`NEEDS_REVISION`, `validated_confidence = 0.4`, `C7_ATTACK_STIX_AUTHORITY = FAIL` `UNSUPPORTED_ID` `T1059.001`; `C1`–`C6`, `C8`–`C10` = `PASS`).
- **R1 Deterministic Revision (`R1_SINGLE_REVISION`, `ControlledDeterministicRepairEngine`):**
  - Attempt ID: `480f91c1-1dc3-4e6f-899e-6ed1373eb706` (`1` attempt, `0` LLM calls).
  - Action: `DROP_UNGROUNDED_ATTACK_TECHNIQUE` on `attack_techniques` (`["T1059.001"]` -> `[]`).
  - `original_draft_sha256`: `68a1182ba1db50f7b795a2477217e4c8b5ea29aafc000603fff4993a128dc62c` (immutable).
  - `revised_draft_sha256`: `33ea5b2570bb74248bac5f372b86312d33b7394a7cc09e1ebeeed5f40a0d19a3`.
  - Preserved Invariants: `detection_objective`, `log_source`, all `3` `selection_conditions` (`sel_image`, `sel_nop`, `sel_whidden`), `filters`, `condition`, `evidence_ids`, `ticket_id`, and `evidence_bundle_id` all `true`.
- **Post-Revision Semantic Validation:** `VERIFIED` (`validated_confidence = 1.0`, `C1`–`C10` all `PASS`, `validation_messages = []`).

---

## 2. Downstream Verification Result (Compiler Failure)
- **Semantic Validation Status:** `VERIFIED`
- **Sigma Compilation Status (`DeterministicSigmaCompiler`):** `FAILED`
  - **Exact Compiler Issue:** `code='UNKNOWN_CONDITION_IDENTIFIER' message="Condition expression references unknown identifier 'selection'. Declared selections: ['sel_image', 'sel_nop', 'sel_whidden']." field='condition' details={'identifier': 'selection'}`
- **Rule Conformance Status:** `SKIPPED_NOT_VERIFIED`
- **Splunk Translation Status:** `SKIPPED_NOT_VERIFIED`
- **Root Cause of Downstream Blocker:** The external LLM draft declared 3 named selections (`sel_image`, `sel_nop`, `sel_whidden`) while emitting `condition: "selection"`. `C6_CONDITION_SYNTAX_AND_NON_CONTRADICTION` in `DetectionSpecValidator` passed `"selection"`, whereas `DeterministicSigmaCompiler` rejects `"selection"` when no selector is named `selection`. No Sigma YAML or Splunk translation artifact was produced.
