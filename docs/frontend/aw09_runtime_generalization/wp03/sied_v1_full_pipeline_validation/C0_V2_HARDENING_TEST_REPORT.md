# C0 V2 Hardening & Test Report (Checkpoint B1)

**Module:** `backend/detection_spec/typed_predicate_grounding_c0_v2.py` (`c0_v2_hardened`)  
**Unit Test Suite:** `tests/unit/test_c0_v2_verification.py` (**5 passed in 0.47s**, `0` failed, `0` skipped)

---

## Hardened Security & Verification Invariants Verified

1. **Full `C0 R1` Atomic & Logsource Pre-Checks Preserved:** Runs `TypedPredicateGroundingServiceR1.verify_proposed_detection_spec` first; never bypasses atomic support, ticket binding, or logsource/field checks.
2. **Hardened Input & Provenance Checks:**
   - Unknown condition identifiers (`UNKNOWN_CONDITION_IDENTIFIER` / `INVALID_CONDITION_EXPRESSION`) -> **Rejected**.
   - Duplicate or empty `selection_id` (`DUPLICATE_SELECTION_ID` / `DUPLICATE_OR_EMPTY_SELECTION_ID`) -> **Rejected**.
   - Ambiguous evidence provenance (`> 1` admitted `evidence_id` on one selection -> `AMBIGUOUS_EVIDENCE_PROVENANCE`) -> **Rejected**.
   - Evidence tampering (`CITED_EVIDENCE_NOT_ADMITTED` / `NON_ADMITTED_OR_TAMPERED_EVIDENCE`) -> **Rejected**.
   - Missing detection objective (`MISSING_DETECTION_OBJECTIVE` when both `detection_objective` and `ticket.description` are empty) -> **Rejected**.
   - Contradictory `equals` values on same field in one branch (`CONTRADICTORY_BRANCH_PREDICATES`) -> **Rejected**.
   - Negation (`NOT`) & filter clauses -> **Rejected**; AST nodes bounded (`MAX_AST_NODES=256`), DNF clauses bounded (`MAX_DNF_CLAUSES=64`).
   - **Fail-Closed Unrecognized Fields:** Unrecognized omitted fields are treated as essential (`unrecognized:<field>`) rather than silently assumed nonessential.
3. **Separated Support Signals:** Returns explicit `atomic_support`, `branch_support`, and `incident_applicable` booleans.
