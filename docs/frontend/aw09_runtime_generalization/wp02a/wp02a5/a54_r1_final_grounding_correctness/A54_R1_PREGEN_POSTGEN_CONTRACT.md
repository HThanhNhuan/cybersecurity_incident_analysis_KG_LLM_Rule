# A5.4-R1 Pre-Generation and Post-Generation Contract

**Module:** `backend/detection_spec/typed_predicate_grounding_r1.py`  
**Class:** `TypedPredicateGroundingServiceR1`

## 1. Pre-Generation Grounding Bundle (`pre_generation_grounding_bundle`)

Produced by `ground_typed_detection_support(...)` for downstream LLM proposal in A5.5:

- `ticket_id`: Verified ticket identifier matching `preflight`.
- `eligible_for_llm_proposal`: `True` whenever valid `narrative_support_items` or verified predicates are present (even if `incident_verified_predicates_count == 0`).
- `selected_evidence_ids`: Ordered list of preflight-admitted evidence IDs.
- `narrative_support_items`: Admitted reference/narrative guidance items with `evidence_id`, `source`, `evidence_role`, `claim_class`, and `raw_value`.
- `verified_predicates`: Atomic `Field Operator Value` tuples with compatibility status (`COMPATIBLE`, `INCOMPATIBLE_SCHEMA`, `INCOMPLETE_SUPPORT`) and claim class (`OBSERVED_INCIDENT`, `SOURCE_CLAIM`, `DERIVED`, `REFERENCE_GUIDANCE`).
- `kg_contributions`: KG-verified relational paths (`origin`, `effective_graph_support`, `flat_independently_supplies`, `verified_path`).

## 2. Post-Generation Offline Verification (`verify_proposed_detection_spec`)

Signature:
`verify_proposed_detection_spec(ticket, grounding_result, proposed_spec) -> Dict[str, Any]`

Checks performed offline without external LLM calls:
1. **Ticket alignment:** Ensures `grounding_result["preflight"]["ticket_id"] == ticket.ticket_id`.
2. **Evidence provenance:** Every `evidence_ids` reference in `proposed_spec["selections"]` must appear in `pre_generation_grounding_bundle["selected_evidence_ids"]`.
3. **Schema & field compatibility:** Validates `logsource` and each selection `field` / `operator` against supported Sigma schema constraints.
4. **Value grounding:** Ensures proposed selection values are supported by admitted evidence text or verified predicates (rejects fabricated values such as `NONEXISTENT_VAL` — verified in `A54_R1_PROPOSAL_VERIFICATION_TRACE.json`).
5. **Output status:** Returns `accepted` (`bool`), `status`, `violations`, and `verified_selections`.
