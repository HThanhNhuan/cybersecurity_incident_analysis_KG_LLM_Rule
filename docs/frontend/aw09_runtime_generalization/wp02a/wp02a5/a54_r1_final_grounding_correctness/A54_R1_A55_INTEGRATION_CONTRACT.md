# A5.4-R1 to A5.5 Integration Contract

**Status:** `A5.5_NOT_AUTHORIZED` (Contract defined offline for future authorization)

## 1. Entry Point for A5.5 Consumer

1. Run `TypedPredicateGroundingServiceR1.ground_typed_detection_support(...)`:
   - For M2 (flat-only baseline): pass `enable_graph_arm=False`, `runtime_graph=None`, `a52_r2_result=None`.
   - For M3 (KG-augmented arm): pass `enable_graph_arm=True`, `runtime_graph=svc_v2.graph`, `a52_r2_result=a52_res`.
2. Inspect `grounding_result["pre_generation_grounding_bundle"]`:
   - Proceed to LLM proposal only if `eligible_for_llm_proposal is True`.
   - Supply `narrative_support_items`, `verified_predicates`, and `kg_contributions` as bounded grounding context.
3. After LLM proposal, run `TypedPredicateGroundingServiceR1.verify_proposed_detection_spec(ticket, grounding_result, proposed_spec)`:
   - Reject any proposal with `accepted is False` (e.g. ungrounded values, invalid `evidence_ids`, or incompatible `logsource`/fields).

## 2. Non-Negotiable Guardrails

- Never bypass `preflight_validate` (`ticket_id`, `title_sha256`, `body_sha256`, `kg_projection`, `eligible_starts`, edge provenance, catalog cross-checks).
- Never mutate `KG V1` (`outputs/kg_v1_runtime/`), `KG V2` (`outputs/kg_v2_runtime/`), `ComplementaryKGFusionServiceR2`, or `TypedPredicateGroundingService`.
- Keep `DEFAULT_RUNTIME_PROJECTION: KG_V1` and `LIVE_AUTHORIZATION: NOT_GRANTED` until explicitly authorized.
