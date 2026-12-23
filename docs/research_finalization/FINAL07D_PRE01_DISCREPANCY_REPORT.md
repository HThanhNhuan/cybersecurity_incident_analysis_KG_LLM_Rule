# FINAL07D — PRE-01 Discrepancy Report (Read-Only Investigation)

## 1. Observed Difference
- **FINAL07B-R1 Offline Counterfactual (`79907452...`)**: `1` authorized observation (`{"Image": "schtasks.exe"}`), `platform/logsource = (windows, process_creation)`, `canonical_candidates = 1`, `ABSTAINED` (`INSUFFICIENT_EVIDENCE`).
- **FINAL07C Full Workflow (`5a4039c7-38d8-4ab4-92bc-f2afbf49b978`)**: `st1_extracted_count = 0`, `observed_records_count = 0`, `platform/logsource = (unknown, unknown)`, `canonical_candidates = 0`, `ABSTAINED` (`INSUFFICIENT_EVIDENCE`).

## 2. Exact Root Cause Identified (Read-Only)
1. **ST-1 Ingestion (`Step 2: TICKET_INGESTED`)**: `TicketIngestionService().ingest()` **did** extract `1` observable (`executable_name: schtasks.exe`, `role: INDICATOR`, `char_span: [9, 21]`), persisted in `security_tickets.observables` and Step 2 `step_metadata`.
2. **ST-2 Enrichment (`GenerationWorkflowService`, line 286)**: `TicketEnrichmentService().enrich(norm_ticket)` returns an `EnrichedTicket` whose observables reside directly on **`enriched_ticket.observables`** (`len = 1`), while **`getattr(enriched_ticket, "ticket", None)` is `None`**.
3. **Adapter Input Selection (`e2_adapter.py`, lines 321 & 326)**: `adapt_application_to_e2_inputs()` reads `norm_ticket = getattr(enriched_ticket, "ticket", None)` and `raw_obs = list(getattr(norm_ticket, "observables", None) or [])`, which resolves to `[]` in the live `GenerationWorkflowService` path, whereas `FINAL07B-R1` offline counterfactuals passed `SimpleNamespace(ticket=SimpleNamespace(observables=...))`.

## 3. Classification
- Attributable to **adapter-to-`EnrichedTicket` schema mismatch** (`enriched_ticket.ticket` vs `enriched_ticket.observables`) between offline reconstruction and live `GenerationWorkflowService` execution.
- No code was modified during `FINAL07D`; both paths abstained at preflight, though via different processing states (`0` vs `1` observation).
