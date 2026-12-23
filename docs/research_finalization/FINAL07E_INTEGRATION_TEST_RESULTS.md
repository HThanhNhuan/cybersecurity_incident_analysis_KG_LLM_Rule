# FINAL07E — Integration and Regression Test Results

## 1. Real-Model Contract Integration Suite (`tests/integration/test_final07e_contract_integration.py`)
Executed with real `TicketIngestionService`, `TicketEnrichmentService`, `EnrichedSecurityTicket`, `adapt_application_to_e2_inputs()`, and `run_retained_e2_pipeline()` (blocked/stubbed provider transport, **0** real LLM dispatches):
1. `test_real_enrichment_to_adapter_pre01_receives_observable_and_abstains`: `PRE-01` receives `1` observable via `DIRECT_ENRICHED_TICKET`, persists `stage7_diagnostics` with `requirements.json` SHA-256 matching `manifest.json`, and abstains at `PREFLIGHT_FEASIBILITY`.
2. `test_direct_vs_nested_precedence_and_conflict_detection`: Verifies direct precedence without silent merge (`collection_conflict = True`).
3. `test_explicit_empty_vs_missing_collection_distinction`: Distinguishes `collection_present=True, collection_empty=True` vs `MISSING_COLLECTION`.
4. `test_narrative_only_observations_cannot_trigger_provider_dispatch`: Confirms `NARRATIVE_ONLY_OBSERVATION_GATE` blocks provider dispatch (`0` calls).
5. `test_structured_pos01_real_model_remains_feasible_without_llm_dispatch`: Confirms `POS-01` preserves `STRUCTURED_TELEMETRY` and `EXPLICIT` grounding.
6. `test_real_ingestion_enrichment_adapter_negative_and_control_fixtures`: Verifies all 7 negative/control fixtures end-to-end through `TicketIngestionService` -> `TicketEnrichmentService` -> `e2_adapter`.

## 2. Regression & Side-Effect-Free Feasibility Verification
- **Pytest**: `45` collected across `test_final07e_contract_integration.py` (6), `test_final07b_e2_adapter_safety.py` (14), `test_final07b_r1_authorization_hardening.py` (14), `test_api_final06e_reconciliation.py` (3), and `test_api_e2_research_summary.py` (8) -> **45 passed, 0 failed**.
- **Side-effect-free `POS-01` preflight**: Re-verified `FEASIBLE` (`deterministic_feasible = True`, `observable_source = DIRECT_ENRICHED_TICKET`) against recorded `retrieved_evidence.json` (`0` LLM calls, `0` DB writes).
- **Limitation**: No post-patch live Ollama inference was executed (explicitly prohibited under `FINAL07E`).
