# SIGMAGEN — TASK 03H-B / 03H-C VERIFICATION-GUIDED REVISION DESIGN

## 1. Design Objective

Establish a configuration-independent, bounded single-step verification-guided revision protocol (**Task 03H-B/C**) that applies identically to `M2_A`, `M3`, and `M2_B` using frozen Task 03G first-pass responses as the historical baseline and **zero access to held-out evaluation events**.

## 2. Protocol Specification

- **Protocol Version:** `task03h_b_bounded_revision_v1` ([TASK03H_PROPOSED_REVISION_PROTOCOL.json](file:///c:/CT502H/thesis-cti/docs/research_refinement/task03h_a_recovery_audit/TASK03H_PROPOSED_REVISION_PROTOCOL.json))
- **Eligible Failure Categories (must satisfy `downstream_compilation_eligible == True` in offline preflight):**
  1. `C0_REJECTED` (e.g., `MUST_PAIR_WITH_IMAGE_PREDICATE_IN_SAME_OBSERVATION` on a branch).
  2. `OBJECTIVE_CONSISTENCY_PENDING_REVIEW` (unresolved objective/claim token when a compatible grounded candidate exists in the registry).
  3. `ABSTAINED` (`abstain=True` despite feasible grounded candidates).
- **Ineligible Categories (preserved as abstentions / rejections):**
  - `DETERMINISTIC_PREFLIGHT_ABSTENTION` (`syn_06`, `syn_08`).
  - Any cell with `downstream_compilation_eligible == False` (`pub_04`).
- **Maximum Revision Attempts:** `1` (single bounded pass).
- **Proposed Additional Inference Budget (after deterministic P11 normalization):** **5** calls across all 48 cells (`pub_06__M2_B`, `pub_07__M2_A`, `syn_04__M2_B`, `syn_07__M2_A`, `syn_07__M3`).
- **Revision Input Contract & Feedback Schema:**
  - Original ticket summary + original canonical candidate registry + original alias map (identical to first pass).
  - First-pass LLM response + machine-readable feedback (`original_status`, `invalid_branches`, `unresolved_claims`, `compatible_grounded_options` from `build_task03h_verification_feedback`).
  - **Strict Prohibitions:** No access to `evaluation_events.jsonl` or `BAL_GT_PATH`; no witness substitution; no objective rewriting to weaken mandatory constraints; no selective per-arm revision.
- **Stopping Conditions:** `REVISED_SPEC_SUCCEEDS_ALL_14_STAGES`, `REVISED_DECISION_ABSTAINS`, or `MAX_REVISION_ATTEMPTS_REACHED (1)`.
- **Paired Experimental Comparison:** Report both First-Pass Baseline (`Task 03G`), Deterministic Normalization (`Task 03H-A`), and Bounded Revision (`Task 03H-B/C`) side-by-side with full provenance (`original_decision_sha256`, `feedback_sha256`, `revised_decision_sha256`).
