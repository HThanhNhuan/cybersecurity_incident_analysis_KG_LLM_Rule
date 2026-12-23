# A5.5-C0 Integration Contract Reconciliation

**Contract Version:** `a55_c0_v1`  
**Modules:** `backend/detection_spec/integration_preflight_c0.py`, `backend/detection_spec/typed_predicate_grounding_r1.py`

## 1. Reconciled Discrepancies (C0-F02)

| Discrepancy | Historical A5.4-R1 | Reconciled `a55_c0_v1` Contract |
|---|---|---|
| Post-gen boolean flag | Returned `verified` only | Returns both `accepted` and `verified` (identical boolean) |
| Post-gen selection/violation details | Returned `selection_results` only | Returns `violations`, `verified_selections`, and `selection_results` |
| Bundle predicate list | Exposed `predicate_validations` at top level only | Exposes `verified_predicates` inside `pre_generation_grounding_bundle` AND `predicate_validations` at top level |
| Bundle KG relationships | Exposed `validated_graph_relationships` in bundle | Exposes both `kg_contributions` and `validated_graph_relationships` inside `pre_generation_grounding_bundle` |
| Post-gen ticket alignment | Not enforced in `verify_proposed_detection_spec` | Enforces `ticket_id` and `ticket_fingerprints` across `ticket`, `grounding_result`, `pre_generation_grounding_bundle`, and `proposed_spec` |
| Missing/unknown verification status | Could be bypassed if caller only checked truthiness | `require_verified_integration_status()` fails closed unless `status == "SUPPORTED"`, `accepted is True`, and `verified is True` |
| Reference guidance vs. incident observation | `TypedPredicateGroundingServiceR1` defaulted `verified=True` on reference guidance | `IntegrationPreflightServiceC0.verify_proposed_detection_spec(..., require_incident_applicability=True)` sets `accepted=False`, `incident_applicable=False`, `status="REFERENCE_GUIDANCE_ONLY"`; `R1` preserves `require_incident_applicability=False` for A5.4-R1 backward compatibility |
