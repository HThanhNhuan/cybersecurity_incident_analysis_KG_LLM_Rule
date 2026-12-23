# AW09-WP02A.0 — Implementation Dependency Matrix (`WP02A` → `WP02B` → `WP02C`)

**Document ID:** `AW09_WP02A0_IMPLEMENTATION_DEPENDENCY_MATRIX.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.0`  
**Scope:** Exact per-file change map (`WP02A.1–A.3`) plus minimal API/UI dependency boundaries (`WP02B`/`WP02C`). Preserves accepted V05 theme and frozen research bundles.  
**Date (UTC):** `2026-12-02`

---

## 1. Exact Source Change Plan for `WP02A.1` – `WP02A.3`

*(Machine-readable detail in [`wp02a0_change_plan.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/design/wp02a0_change_plan.json).)*

| Sub-Package | Exact File & Function / Class | Summary of Minimal Change | Upstream Dependencies |
|---|---|---|---|
| **WP02A.1** | `backend/application/integration/llm_runtime_factory.py` (`get_llm_provider`, `probe_readiness`) | Enforce `LLM_EXECUTION_POLICY` fail-closed semantics; stop silent fallback to `ControlledDemoLLMProvider` when external mode enabled/selected. | None |
| **WP02A.1** | `backend/api/routes/system.py` (`get_capabilities`) & `backend/api/schemas/system.py` (`CapabilitiesResponse`) | Separate `live_generation.status="AVAILABLE"` (`EXTERNAL_LIVE`) from `"CONTROLLED_ONLY"` (`AVAILABLE_CONTROLLED`); document enum cleanly. | `llm_runtime_factory.py` |
| **WP02A.1** | `backend/detection_spec/gemini_provider.py`, `openai_provider.py`, `detection_spec_models.py` | Populate `ProviderExecutionTelemetry` (`requested_model`, `runtime_model`, `request_fingerprint_sha256`, `provider_request_id`, `attempt_count`, `retry_reasons`, `rate_limit_status`, secret-masked error, token `usage` even when raising); expose on `DetectionSpecificationResult.provider_telemetry`. | None |
| **WP02A.1** | `backend/detection_spec/detection_spec_service.py` & `generation_workflow_service.py` (`1145-1360`), `dto/generation_dto.py`, `api/schemas/generation.py`, `research_trace/trace_builder.py` | Persist provider telemetry on both `DRAFT_GENERATED=SUCCESS` and `DRAFT_GENERATED=FAILED`; surface read-only top-level provider provenance on `GenerationRunDTO` / `GenerationRunResponse` cleanly (`None` for legacy runs). | Provider telemetry changes |
| **WP02A.2** | `backend/fusion/evidence_fusion_service.py` (`fuse`, `lines 311-346`) | Compute deterministic `graph_relevance_score` from hop/edge confidence; reserve `<= 3` KG-discovered evidence slots inside `max_supporting_evidence=10` when present; assert empty KG in `FLAT_RETRIEVAL_NO_KG`. | None |
| **WP02A.2** | `backend/detection_spec/context_models.py`, `context_assembler.py`, `prompt_builder.py` | Add `ContextGraphPathItem` + `DetectionGenerationContext.graph_context`; prioritize incident-relevant edges within char budget; log truncation/exclusion reasons & `estimated_tokens_char_div_4`; explain `graph_context` in `SYSTEM_PROMPT_TEMPLATE`. | `evidence_fusion_service.py` |
| **WP02A.2** | `backend/application/services/generation_workflow_service.py` (`1069-1071`, `1245-1356`) & `trace_builder.py` | Replace hardcoded `"kg_triples_injected_count": 0` with measured serialized KG evidence + KG path counts (`DISCOVERED -> SELECTED -> INCLUDED -> SERIALIZED -> CITED -> VERIFIED`). | `context_assembler.py` |
| **WP02A.3** | `backend/tickets/observable_extractor.py` (`DOMAIN_PATTERN`, `extract_from_text`) | Skip domain extraction for executable/script extensions (`.exe`, `.dll`, `.sys`, `.bat`, `.ps1`, etc.) so `schtasks.exe` isn't flagged as invalid domain. | None |
| **WP02A.3** | `backend/application/integration/grounding_contract_adapter.py` (`apply_grounding`) | Replace 2-branch `if/elif` with extensible `LOGSOURCE_SCHEMA_REGISTRY` supporting `process_creation`, `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`, preserving strict negative fail-closed checks and setting `platforms` / `compatible_services`. | `observable_extractor.py` |
| **WP02A.3** | `backend/detection_spec/detection_spec_validator.py` (`1092-1162`) & `prompt_builder.py` | Validate `log_source.service` against explicit category-compatible telemetry channels grounded via `detection_context`; instruct LLM clearly on `log_source.service` rules. | `grounding_contract_adapter.py` |
| **WP02A.3** | `backend/application/services/generation_workflow_service.py` (`1145-1472`), `detection_spec_service.py`, `persistence/repositories/revision_attempt_repo.py` | Enable bounded single-attempt LLM repair (`max_repair_attempts=1` configurable), persist immutable `DraftRevisionAttemptRecord` using existing ORM table, re-run full validator, fail closed if still unverified (zero Sigma compilation on unverified drafts). | `detection_spec_validator.py`, `Provider` |

---

## 2. Backend & Frontend Dependency Boundaries (`WP02B` & `WP02C` — Not Implemented Here)

Preserve accepted V05 Light Glassmorphism design (`DashboardView`, `TicketsView`, `AnalysisWorkspaceView`, `ResearchExperiment`); apply zero visual theme replacement.

| Target Operational Surface | Minimum `WP02B` Backend Contract Required | Minimum `WP02C` Frontend Change Required | Dependency Link |
|---|---|---|---|
| **`/generation-runs` & `/generation-runs/:runId`** | Add optional `mode`, `provider_mode`, `generation_architecture`, and `cohort` query filters + facet counts on `GET /api/v1/generation-runs`; surface `provider_mode`/`requested_model`/`runtime_model` on `GenerationRunResponse`. | Add provider-mode & cohort badges/filters; fix `.search-input` `--bg-canvas` bug (`GenerationRunsView.vue:724`); fix omitted `limit` (`GenerationRunDetailView.vue:726`); restyle dark sidebar in V05 light glass; show `draft_revision_attempts`. | Depends on **`WP02A.1`** + **`WP02A.3`** |
| **`/rules` & `/rules/:ruleId`** | Add full-corpus `status_counts` (`total_active`, `total_invalid`, `distinct_logical_rule_ids`), server-side `search`, `level`, and `validation_status` params on `GET /api/v1/rules`. | Compute KPIs from backend totals (fix `"10"` vs `"29"`); fix `CodeViewer.vue` contrast (`#E2E8F0` on `#0F172A`); restyle `RulesCatalogView.vue`/`RuleDetailView.vue` dark panels to V05; badge `(logical_rule_id, version)`. | Independent of `WP02A`, pairs cleanly with `WP02A.3` |
| **`/evaluation` (`PRQ-API-02`)** | Add paginated `GET /api/v1/evaluation-runs` & `GET /api/v1/replay-runs`; remove `case_id in logical_rule_id.lower()` heuristic (`replay_workflow_service.py:169`); add `telemetry_file` selector supporting `devicefileevents.jsonl` and non-frozen labeled test packs. | Remove `PRQ-API-02` blocker banner; add global eval/replay ledger table + API-backed searchable rule picker (removing hardcoded UUID `37ef869b...`); restyle dark strip/pills to V05. | Depends on **`WP02A.3`** compatibility matrix |
| **`/activity` & `/webhooks` (`PRQ-API-01`)** | Add read-only paginated `GET /api/v1/activity` synthesizing domain milestones (`ticket`, `generation`, `rule`, `replay`, `evaluation`), separate from `GET /api/v1/webhook-deliveries` (plus backend aggregate counts on `/webhook-deliveries`). | Remove `PRQ-API-01` banner; wire `/activity` to `/api/v1/activity`; fix `deliveryFailureCount` bug (`0` when disabled); fix `/webhooks` page-1 KPIs & dark flow pills; pass `?ruleId=` on replay/eval resource links. | Independent |
| **`/tickets`, `/workspace`, `/dashboard`, `/system`** | Update `SecurityTicketRecord.status` consistently on generation complete/fail; preserve `AuthoritativeCasesView` APP-4.4D isolation. | Coordinate Pinia invalidation after `TicketsView` `generateForSelectedTicket()` (`loadTickets()`, `fetchCorpusAnalytics()`, `dashboardStore.refreshDashboard()`); fix `AppSidebar.vue:95` typo -> `"System Status"` & add `/system-status` alias. | Cross-store polish |
