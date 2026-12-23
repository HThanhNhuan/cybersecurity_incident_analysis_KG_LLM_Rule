# FINAL07E — Application Contract Repair

## 1. Verified Schema Mismatch
- `TicketEnrichmentService.enrich()` returns `EnrichedSecurityTicket` (`backend/tickets/enrichment/enrichment_models.py`), which exposes `observables: List[NormalizedObservable]` directly on `enriched_ticket.observables` and has **no** `.ticket` attribute.
- Previously, `adapt_application_to_e2_inputs()` in `backend/application/e2_methodology/e2_adapter.py` read `getattr(enriched_ticket, "ticket", None)` followed by `getattr(norm_ticket, "observables", None)`, causing `PRE-01` (`5a4039c7...`) to receive `st1_extracted_count = 0` in the live `GenerationWorkflowService` path.
- No other `e2_adapter.py` field depended on `enriched_ticket.ticket`.

## 2. Minimal Contract Repair (`e2_adapter.py`)
Added `_resolve_enriched_observables(enriched_ticket)` with explicit, deterministic precedence:
1. **`DIRECT_ENRICHED_TICKET`**: `enriched_ticket.observables` when present and non-`None` (authoritative `EnrichedSecurityTicket` contract).
2. **`NESTED_TICKET_FALLBACK`**: `enriched_ticket.ticket.observables` when direct `observables` is absent/`None`.
3. **`MISSING_COLLECTION`**: `[]` with `collection_present = False`.

Never silently merges conflicting direct and nested collections (`collection_conflict = True` recorded in `adapter_diagnostics`). Distinguishes `collection_present` vs `collection_empty`, `st1_extracted_count` / `observables_received_count`, `authorized_observed_count`, and `rejected_or_ambiguous_count`.
