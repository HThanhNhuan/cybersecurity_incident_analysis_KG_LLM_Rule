# Existing Revision & Repair Eligibility Report (`29280990-997a-4756-85dd-c22045df030b`)

## 1. Observed V3 Revision/Repair Status
- **Deterministic Revision (`revision_policy`):** `None` (`SPEC_VERIFIED.revision = null`, `draft_revision_attempts = []`).
- **Single-Turn LLM Repair (`enable_single_turn_llm_repair`):** `False` (`single_turn_repair_policy = "DISABLED_BY_POLICY"`, `repair_attempted = False`, `repair_outcome = "DISABLED_BY_POLICY"`).

## 2. Eligibility Under Existing Policy
1. **Deterministic Revision (`backend/detection_spec/draft_revision.py` L248, L475–484):**
   - **Eligible:** **YES** (`validation_status == "NEEDS_REVISION"`, `C7_ATTACK_STIX_AUTHORITY` maps to `E_ATTACK_MAPPING` -> `DROP_UNGROUNDED_ATTACK_TECHNIQUE`).
   - **Behavior:** Removes ungrounded `T1059.001` from `attack_techniques` (`[]`) while preserving all 3 grounded `selection_conditions` (`sel_image`, `sel_nop`, `sel_whidden`) and `log_source`, then re-validates through Stage 9 without modifying validator rules or making any external LLM call.
2. **Single-Turn LLM Repair (`generation_workflow_service.py` L1810, L2089):**
   - **Eligible if enabled:** **YES** (`NEEDS_REVISION`), **but** disabled by the 1-dispatch diagnostic budget (`max_repair = 0`).

## 3. Smallest Recommended Next Step
Enable **offline deterministic revision (`R1_SINGLE_REVISION`)** on a replay/diagnostic test of the existing V3 draft (zero external LLM calls, zero validator changes) or authorize a future single-dispatch diagnostic with `R1_SINGLE_REVISION` enabled, keeping `max_repair = 0`.
