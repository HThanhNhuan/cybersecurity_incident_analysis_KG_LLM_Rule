# AW09-WP02A.5-A5.4 — Offline Context Adapter Contract (`D8`)

`TypedPredicateGroundingService.ground_typed_detection_support()` outputs `context_adapter`:
- `selected_evidence_ids`: preflight-admitted evidence IDs.
- `typed_support_count`, `fully_supported_predicates_count`, `partially_supported_predicates_count`.
- `estimated_evidence_text_tokens`: carried from A5.3-R2 budget consumption.
- `actual_serialized_context_tokens`: `null` (`None` — no LLM prompt serialization performed).
- `serialized_to_llm`: `False`
- `cited_in_output`: `False`
- `verified_contribution`: `False`
