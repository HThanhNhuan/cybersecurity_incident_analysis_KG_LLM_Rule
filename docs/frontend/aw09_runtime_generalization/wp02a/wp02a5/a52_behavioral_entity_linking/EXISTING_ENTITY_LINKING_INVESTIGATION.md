# AW09-WP02A.5-A5.2 — Existing Entity Linking Investigation (B1)

1. **Ticket-to-Entity Extraction (`backend/tickets/enrichment/ticket_enrichment_service.py:162-195`):**
   - `TicketEnrichmentService.enrich()` iterates strictly over `normalized_ticket.observables` and explicit `mitre_mapping` (`Zero semantic text inference`).
2. **Exact ID & Alias Matching:**
   - `CanonicalGrounder` and `AttackReferenceGrounder` resolve technical IOCs and explicit `Txxxx` IDs only.
3. **Existing Limitations:**
   - Narrative tickets without technical IOCs (`observables_count = 0`, such as `P02` / `TICKET-DS-003`) produce `grounded_entities_count = 0` and `grounded_attacks_count = 0`.
4. **Graph Seed Generation (`backend/application/services/generation_workflow_service.py:721-752`):**
   - Stage 5 passes `seed_evidence_ids` from flat retrieval into `graph_service.expand()`, ignoring enrichment canonical entity IDs.
5. **Historical P01 & P02 Outcomes:**
   - `P01`: `1` `GRAPH_DISCOVERED` candidate (`0acadc98...`, `0.295`), excluded by `BELOW_FUSION_BUDGET_CUTOFF`.
   - `P02`: `0` grounded entities, `10/10` selected flat evidence items isolated in KG V1, `5` edges from low-ranked flat seeds `#41`/`#43` excluded (`DISCONNECTED_OR_INCOMPLETE_PATH`).
