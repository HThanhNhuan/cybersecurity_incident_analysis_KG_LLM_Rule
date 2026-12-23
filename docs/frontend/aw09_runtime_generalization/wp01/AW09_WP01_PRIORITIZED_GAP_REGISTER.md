# AW09-WP01 — Prioritized Gap Register (WP01-F)

**Workstream:** `WP01-F — Gap Register & Implementation Planning`  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**Date (UTC):** `2026-12-02`  
**Allowed Classifications Used:** `SCIENTIFIC_BLOCKER`, `RUNTIME_BLOCKER`, `DATA_INTEGRITY_BLOCKER`, `API_CONTRACT_GAP`, `UI_UX_GAP`, `OBSERVABILITY_GAP`, `DOCUMENTATION_GAP`, `OPTIONAL_ENHANCEMENT`.

---

## Summary Priority Index

| Gap ID | Classification | Severity | Short Title | Primary Module |
|---|---|---|---|---|
| **GAP-01** | `SCIENTIFIC_BLOCKER` | CRITICAL | Runtime `LIVE_GENERATION` executes `ControlledDemoLLMProvider` (`0/54` external LLM calls) | `llm_runtime_factory.py`, `start_backend_research.ps1`, `system.py` |
| **GAP-02** | `SCIENTIFIC_BLOCKER` | CRITICAL | `KG_ASSISTED` prompt exposure nullified (`0/46` DB runs inject KG discoveries/triples) | `evidence_fusion_service.py`, `context_assembler.py`, `generation_workflow_service.py` |
| **GAP-03** | `RUNTIME_BLOCKER` | CRITICAL | Grounding & deterministic drafting hardcoded to 2 categories / 6 `.exe` binaries | `grounding_contract_adapter.py`, `controlled_demo_llm_provider.py`, `observable_extractor.py` |
| **GAP-04** | `RUNTIME_BLOCKER` | CRITICAL | External LLM logsource schema mismatch (`8/9` Gemini rejections) & repair disabled (`max_repair_attempts=0`) | `generation_workflow_service.py`, `dependencies.py`, `detection_spec_service.py` |
| **GAP-10** | `SCIENTIFIC_BLOCKER` | HIGH | Non-held-out overlap & lack of multi-category labeled held-out benchmark | `CASE_REGISTRY_AND_LEAKAGE_AUDIT.json`, `benchmark_manifest.json` |
| **GAP-05** | `API_CONTRACT_GAP` | HIGH | `PRQ-API-02` missing global `/evaluation-runs` & `/replay-runs`; custom-rule evaluation blocked | `routes/evaluation.py`, `routes/replay.py`, `EvaluationView.vue` |
| **GAP-06** | `API_CONTRACT_GAP` | HIGH | `PRQ-API-01` missing `/activity`; `webhook-deliveries` mislabels `19` `generation.failed` as HTTP failures | `routes/webhooks.py`, `stores/activity.ts`, `ActivityFeedView.vue` |
| **GAP-07** | `UI_UX_GAP` | HIGH | `CodeViewer.vue` dark-on-dark contrast (`#475569` on `#0F172A`) & legacy dark operational views | `CodeViewer.vue`, `tokens.css`, `RulesCatalogView.vue`, `GenerationRunDetailView.vue` |
| **GAP-08** | `DATA_INTEGRITY_BLOCKER` | HIGH | Pagination KPI mismatches (`10` Active vs `29`), repeated logical IDs, run sidebar truncation (`50/54`) | `stores/rules.ts`, `RulesCatalogView.vue`, `GenerationRunDetailView.vue`, `WebhooksView.vue` |
| **GAP-09** | `OBSERVABILITY_GAP` | MEDIUM | Stale cross-store state after generation, unsynced ticket statuses (`TKT-8837..8841`), undifferentiated `53.7%` cohort | `stores/tickets.ts`, `TicketsView.vue`, `GenerationRunsView.vue` |
| **GAP-11** | `UI_UX_GAP` | LOW | Sidebar typo (`Settings & Setting Status`), missing `/system-status` alias | `AppSidebar.vue`, `router/index.ts` |

*(Machine-readable twin: `docs/frontend/aw09_runtime_generalization/wp01/wp01_gap_register.json`.)*

---

## Detailed Gap Entries

### GAP-01 — `LIVE_GENERATION` Executes Controlled Regex Stub Instead of External LLM
- **Gap ID:** `GAP-01`
- **Classification:** `SCIENTIFIC_BLOCKER`
- **Affected module:** `LLMRuntimeFactory`, startup scripts, `CapabilitiesResponse`
- **Exact source locator:** `scripts/start_backend_research.ps1:1-5`; `backend/application/integration/llm_runtime_factory.py:48-155`; `backend/api/routes/system.py:85-119`; `backend/api/schemas/system.py:49`
- **Current behavior:** All `54` runs in `data/app.db` have `0` external LLM executions. All `28` `DRAFT_GENERATED=SUCCESS` runs (including `108a4177`) ran `ControlledDemoLLMProvider` (`model_identifier="controlled-deterministic-v1"`), while `run.mode` records `"LIVE_GENERATION"` and `GET /api/v1/capabilities` reports `live_generation.status = "AVAILABLE"`.
- **Expected behavior:** External live LLM execution and controlled deterministic execution are cleanly distinguished in `capabilities`, `generation_runs`, and UI; genuine live LLM generation runs end-to-end when authorized.
- **Reproduction evidence:** `wp01_db_evidence_summary.json` (`draft_generated_provider_breakdown`: `28` `ControlledDemoLLMProvider`, `0` `OpenAIResponsesProvider`/`GeminiProvider`; run `108a4177` `duration_ms=13`).
- **Root cause:** Confirmed: `scripts/start_backend_research.ps1` disables OpenAI live calls and enables `CONTROLLED_LLM_ENABLED=true`; `GenerationWorkflowService` assigns `mode="LIVE_GENERATION"` to all non-frozen API runs.
- **Severity:** CRITICAL
- **Scientific impact:** Invalidates any claim that persisted runtime rules demonstrate LLM generalization.
- **Operational impact:** Misleads operators/reviewers into thinking real AI generation is active when deterministic templates are running.
- **Proposed resolution:** Surface `provider_mode` (`CONTROLLED_TEST_PROVIDER` vs `EXTERNAL_LIVE_PROVIDER`) prominently in `GenerationRunResponse`, `CapabilitiesResponse`, and `/generation-runs` UI; fix external LLM readiness (`GAP-04`) and validate external execution in a dedicated WP03 evaluation phase.
- **Dependencies:** `GAP-02`, `GAP-04`
- **Required tests:** Unit test `CapabilitiesResponse` distinguishing `AVAILABLE_CONTROLLED` vs `AVAILABLE`; integration test asserting `provider_mode` serialization on `GenerationRunResponse`.
- **Acceptance criteria:** `/capabilities` accurately distinguishes `CONTROLLED_DEMONSTRATOR` from `EXTERNAL_LLM_LIVE`; UI clearly badges controlled runs vs live external LLM runs.

---

### GAP-02 — `KG_ASSISTED` Evidence Dropped in Fusion & Omitted from LLM Context
- **Gap ID:** `GAP-02`
- **Classification:** `SCIENTIFIC_BLOCKER`
- **Affected module:** `EvidenceFusionService`, `DetectionContextAssembler`, `DetectionPromptBuilder`, `GenerationWorkflowService`
- **Exact source locator:** `backend/fusion/evidence_fusion_service.py:311-346`; `backend/detection_spec/context_models.py:1-107`; `backend/detection_spec/context_assembler.py:1-429`; `backend/application/services/generation_workflow_service.py:1069-1071`
- **Current behavior:** `EvidenceFusionService` initializes KG-discovered evidence IDs with `retrieval_score=0.0` and `graph_relevance_score=0.0`, losing `0.65` weight budget and falling below top-`10` cutoff. Meanwhile `DetectionGenerationContext` lacks a `graph_context` field and `GenerationWorkflowService` hardcodes `"kg_triples_injected_count": 0`.
- **Expected behavior:** KG-discovered evidence items receive non-zero `graph_relevance_score` (and/or reserved diversity slots) and bounded KG relational triples are serialized into `DetectionGenerationContext`.
- **Reproduction evidence:** `0 / 46` `KG_ASSISTED` runs in `data/app.db` included any `kg_discovered_evidence_ids` in `FUSION_COMPLETED` or `CONTEXT_BUILT` (`wp01_deep_db_audit.json`); `PAIRED_PROMPT_EXPOSURE_LEDGER.json` confirmed `6 / 7` tickets had identical evidence items (`has_context_difference=false`).
- **Root cause:** Confirmed in `evidence_fusion_service.py:336-337` (`0.0, 0.0` initialization) and missing `graph_context` serialization in `context_models.py`.
- **Severity:** CRITICAL
- **Scientific impact:** Renders `KG_ASSISTED` vs `FLAT_RETRIEVAL_NO_KG` paired LLM experiments vacuous because KG content never reaches the LLM prompt.
- **Operational impact:** Graph traversal executes without improving downstream rules.
- **Proposed resolution:** Propagate graph path scores from `GraphExpansionService` into `EvidenceFusionService`, reserve bounded KG-derived evidence/triple slots in `DetectionGenerationContext` + `DetectionPromptBuilder`, and log verified prompt exposure deltas.
- **Dependencies:** None
- **Required tests:** Paired context-assembly unit/integration tests verifying non-zero KG item or triple delta excluding telemetry counters.
- **Acceptance criteria:** Serialized `user_prompt` in `KG_ASSISTED` measurably contains grounded KG-discovered items and/or KG paths absent in `FLAT_RETRIEVAL_NO_KG`.

---

### GAP-03 — Rigid Two-Category Grounding Contract & Filename/Domain Collision
- **Gap ID:** `GAP-03`
- **Classification:** `RUNTIME_BLOCKER`
- **Affected module:** `GroundingContractAdapter`, `ControlledDemoLLMProvider`, `ObservableExtractor`
- **Exact source locator:** `backend/application/integration/grounding_contract_adapter.py:165-177`; `backend/application/integration/controlled_demo_llm_provider.py:126-173`; `backend/tickets/observable_extractor.py:70-73`
- **Current behavior:** `GroundingContractAdapter` uses an exclusive `if process ... elif network ... else empty` gate allowing only `process_creation` (`Image`, `CommandLine`) or `network_connection` (`DestinationIp`, `DestinationPort`). `ControlledDemoLLMProvider` rejects `network_connection` and requires `.exe`/6 binary names + flags. `ObservableExtractor.DOMAIN_PATTERN` flags `schtasks.exe` as a rejected invalid domain.
- **Expected behavior:** `GroundingContractAdapter` supports extensible Sigma logsource schemas (`process_creation`, `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`, `authentication`/cloud); `ObservableExtractor` ignores Windows executable/script extensions in `DOMAIN_PATTERN`.
- **Reproduction evidence:** `7/25` failed DB runs blocked at `CONTEXT_BUILT`; Case 04 Tier-2 `process_access` 100% skipped; run `108a4177` `TICKET_INGESTED` rejected `schtasks.exe` as invalid domain.
- **Root cause:** Confirmed in `grounding_contract_adapter.py:165-177` and `observable_extractor.py:70-73`.
- **Severity:** CRITICAL
- **Scientific impact:** Restricts pipeline evaluation to narrow Windows CLI process creation + 1 static IP case.
- **Operational impact:** Blocks real-world analyst tickets covering file drops, registry run-keys, DNS, LSASS access, or multi-stage behaviors.
- **Proposed resolution:** Replace `if/elif` with schema-capability lookup supporting common Sigma Sysmon/MDE/Windows/DNS/auth logsource categories & fields; exclude executable/script suffixes from `DOMAIN_PATTERN`.
- **Dependencies:** None
- **Required tests:** Unit tests for file, registry, DNS, `process_access`, network, and multi-behavior grounding + `schtasks.exe` non-rejection test.
- **Acceptance criteria:** Tickets spanning `>= 5` distinct logsource categories pass Stage 7 `CONTEXT_BUILT` with valid required fields/log sources and without spurious `.exe` domain warnings.

---

### GAP-04 — External LLM Logsource Grounding Rejection & Disabled Self-Repair
- **Gap ID:** `GAP-04`
- **Classification:** `RUNTIME_BLOCKER`
- **Affected module:** `GenerationWorkflowService`, `DetectionSpecificationService`, `DetectionSpecValidator`, `dependencies.py`
- **Exact source locator:** `backend/application/services/generation_workflow_service.py:1145-1146, 1424-1472`; `backend/api/dependencies.py:119-134`; `backend/detection_spec/detection_spec_service.py`; `outputs/llm_stability_gemini_final/llm_stability_trials.csv:2-14`
- **Current behavior:** `GenerationWorkflowService` runs `DetectionSpecificationService` with `max_repair_attempts=0` and `revision_policy=None` (`draft_revision_attempts` table has `0` rows). In the live Gemini stability run (`gemini-3.6-flash`), `6/15` calls failed API timeout/429 and `8/9` valid drafts failed Stage 9 (`NEEDS_REVISION`) primarily because Gemini set `log_source.service="sysmon"` or `"powershell"` when `required_log_sources` listed only `["process_creation"]` (`1/9 = 11.1%` verified).
- **Expected behavior:** Prompt & validator contract aligns cleanly on permitted `log_source` fields/services for Sigma (`category` vs optional grounded `service`), and bounded 1-attempt `RepairPromptBuilder` executes on `NEEDS_REVISION` drafts while enforcing anti-leakage guards.
- **Reproduction evidence:** `outputs/llm_stability_gemini_final/llm_stability_summary.json` (`overall_verification_pass_rate: 0.1111`, `LOG_SOURCE_GROUNDING: 8`, `failed_api_calls: 6`); `data/app.db` `draft_revision_attempts = 0`.
- **Root cause:** Confirmed: prompt doesn't unambiguously constrain `log_source.service` to nullable/grounded values relative to validator rules, and live DI disables `max_repair_attempts=1`.
- **Severity:** CRITICAL
- **Scientific impact:** Live Gemini execution fails ~89% of otherwise structurally valid drafts.
- **Operational impact:** Turning on Gemini/OpenAI in production API without this fix causes frequent Stage 9 aborts.
- **Proposed resolution:** Clarify `log_source` schema contract in `DetectionPromptBuilder`/`DetectionSpecValidator`, enable bounded `max_repair_attempts=1` (persisting `DraftRevisionAttemptRecord` cleanly), and refine provider timeout/retry observability.
- **Dependencies:** `GAP-01`, `GAP-03`
- **Required tests:** Offline mocked Gemini retry/repair tests confirming `DraftRevisionAttemptRecord` persistence and `service` validation handling.
- **Acceptance criteria:** `NEEDS_REVISION` drafts trigger at most 1 bounded repair attempt persisted to `draft_revision_attempts`; validator rejects ungrounded fields/services cleanly only when actually invalid.

---

### GAP-05 — Missing Global Evaluation/Replay Collections (`PRQ-API-02`) & Custom-Rule Evaluation Blocker
- **Gap ID:** `GAP-05`
- **Classification:** `API_CONTRACT_GAP`
- **Affected module:** Evaluation & Replay routes, `EvaluationWorkflowService`, `ReplayWorkflowService`, `EvaluationView.vue`
- **Exact source locator:** `backend/api/routes/evaluation.py:32-114`; `backend/api/routes/replay.py:29-96`; `backend/application/services/evaluation_workflow_service.py:69-93`; `backend/application/services/replay_workflow_service.py:77-106,169`; `frontend/src/views/EvaluationView.vue:571-581,667-701`
- **Current behavior:** Global `GET /api/v1/evaluation-runs` and `GET /api/v1/replay-runs` do not exist (`PRQ-API-02` blocker). `/evaluation` forces manual UUID entry or 4 hardcoded preset pills (including live DB UUID `37ef869b...`). Replay only runs hardcoded `deviceprocessevents.jsonl` (missing `devicenetworkevents.jsonl`). Evaluation fails closed on all custom rules (`GROUND_TRUTH_UNAVAILABLE`). `replay_workflow_service.py:169` also uses risky substring `case_id in rule_rec.logical_rule_id.lower()`.
- **Expected behavior:** Global paginated `/evaluation-runs` and `/replay-runs` APIs power searchable dropdowns and tables in `/evaluation`; Replay supports selectable telemetry datasets (`process`, `file`, or custom labeled fixtures) without substring matching; Evaluation supports newly created benchmark datasets cleanly separated from frozen APP-4.4D cases.
- **Reproduction evidence:** `EvaluationView.vue:571-581`; `evaluation.py` routes inspection; `wp01_db_evidence_summary.json` (`17` replays, `10` evals).
- **Root cause:** Confirmed missing FastAPI routes and single-source Replay/Evaluation service design.
- **Severity:** HIGH
- **Scientific impact:** Custom rules cannot undergo quantitative confusion-matrix evaluation inside the app.
- **Operational impact:** Clunky UUID copy-pasting workflow and `PRQ-API-02` blocker banner on `/evaluation`.
- **Proposed resolution:** Add paginated `GET /api/v1/evaluation-runs` and `GET /api/v1/replay-runs`, remove substring matching on `logical_rule_id`, add dataset selector for replay (using existing `devicefileevents.jsonl` + custom labeled fixtures), and populate `/evaluation` rule picker dynamically from `GET /api/v1/rules`.
- **Dependencies:** `GAP-03`
- **Required tests:** FastAPI integration tests for global collection routes; Vitest tests for `EvaluationView.vue` without `PRQ-API-02`.
- **Acceptance criteria:** Zero `PRQ-API-02` blocker; global replay/eval runs browsable; custom rules can replay against selectable telemetry sets and evaluate against non-frozen labeled test packs while frozen Case 01–03 stay immutable.

---

### GAP-06 — Missing Unified Activity Endpoint (`PRQ-API-01`) & Misleading `19` Delivery Failures
- **Gap ID:** `GAP-06`
- **Classification:** `API_CONTRACT_GAP`
- **Affected module:** Activity & Webhook routes/stores
- **Exact source locator:** `backend/api/routes/webhooks.py:19-63`; `backend/api/routes/__init__.py`; `frontend/src/stores/activity.ts:116-140`; `frontend/src/views/ActivityFeedView.vue:161-179,269-275`
- **Current behavior:** `GET /api/v1/activity` does not exist (`PRQ-API-01`). `/activity` pulls from `GET /webhook-deliveries?limit=100` (`80` `DISABLED` rows, `0` HTTP attempts) and computes `deliveryFailureCount` by matching `event_type.includes('failed')`, labeling `19` `generation.failed` event envelopes as **`19` `"Delivery Failures"`**.
- **Expected behavior:** `GET /api/v1/activity` serves paginated cross-module operational lifecycle events; HTTP webhook delivery failure counts strictly reflect `delivery_status === 'FAILED'` (showing `0` when webhooks are disabled).
- **Reproduction evidence:** `wp01_db_evidence_summary.json` (`80` rows, `attempt_count=0`, `19` `generation.failed`); `stores/activity.ts:117`.
- **Root cause:** Confirmed missing `/activity` backend endpoint + buggy boolean `|| item.event_type.includes('failed')` in `stores/activity.ts:117`.
- **Severity:** HIGH
- **Scientific impact:** Distorts operational observability metrics during demonstrator inspection.
- **Operational impact:** False `"19 Delivery Failures"` metric and missing unified activity ledger.
- **Proposed resolution:** Add read-only paginated `GET /api/v1/activity` querying persisted ticket/run/rule/replay/eval tables, separate HTTP webhook metrics strictly from workflow failure events, and add deep-links (`?ruleId=...` for evaluation/replay).
- **Dependencies:** None
- **Required tests:** Backend route test for `/activity` pagination/filtering + `stores/activity.spec.ts` verifying `0` HTTP delivery failures for disabled webhooks.
- **Acceptance criteria:** `PRQ-API-01` banner resolved; `/activity` reflects real cross-module events accurately and distinguishes workflow failures from webhook transport failures.

---

### GAP-07 — `CodeViewer.vue` Dark-on-Dark Contrast Defect & Legacy Dark Operational Views
- **Gap ID:** `GAP-07`
- **Classification:** `UI_UX_GAP`
- **Affected module:** `CodeViewer.vue`, `tokens.css`, `FilterSelect.vue`, `RulesCatalogView.vue`, `RuleDetailView.vue`, `GenerationRunDetailView.vue`, `GenerationRunsView.vue`, `EvaluationView.vue`, `WebhooksView.vue`
- **Exact source locator:** `frontend/src/components/common/CodeViewer.vue:129-225`; `frontend/src/styles/tokens.css:29,46-50`; `frontend/src/components/common/FilterSelect.vue:113`; `frontend/src/views/GenerationRunsView.vue:724`; `frontend/src/views/RulesCatalogView.vue:1049-1759`; `frontend/src/views/RuleDetailView.vue:961-1326`; `frontend/src/views/GenerationRunDetailView.vue:2716-2900`; `frontend/src/views/EvaluationView.vue:1367,1524-1890`; `frontend/src/views/WebhooksView.vue:810`
- **Current behavior:** `CodeViewer` renders dark text tokens (`#0B1D43`, `#475569`) on dark slate `#0F172A` (`~1.2:1–2.3:1` contrast). `GenerationRunsView .search-input` resolves `--bg-canvas` rainbow gradient. Several operational views (`/rules`, `/rules/:ruleId`, `/generation-runs/:runId` sidebar, `/evaluation` hero strip, `/webhooks` pills) still render dark `rgba(13, 20, 38, ...)` panels on the V05 light canvas.
- **Expected behavior:** Accessible high-contrast code display (`>= 7:1` WCAG AAA/AA), clean light input surfaces, and consistent `THEME_V05_LIGHT_GLASSMORPHISM` styling across all operational pages matching `DashboardView`, `TicketsView`, `AnalysisWorkspaceView`, and `ResearchExperiment`.
- **Reproduction evidence:** Verified CSS inspection across `tokens.css`, `CodeViewer.vue`, and `wp01_ui_style_audit.py`.
- **Root cause:** Incomplete CSS token migration from dark theme to `THEME_V05_LIGHT_GLASSMORPHISM`.
- **Severity:** HIGH
- **Scientific impact:** Prevents legibility of YAML Sigma rules, JSON specs, and SPL translations during inspection.
- **Operational impact:** Visual inconsistency and illegible code/filter controls.
- **Proposed resolution:** Scoped light/high-contrast fix in `CodeViewer.vue` (light text `#E2E8F0` on `#0F172A` or light card theme), replace `--bg-canvas` on `.search-input`, and restyle legacy dark classes in `/rules`, `/rules/:ruleId`, `/generation-runs/:runId`, `/evaluation`, `/webhooks`, and `FilterSelect.vue` using V05 frosted glass tokens.
- **Dependencies:** None
- **Required tests:** Vitest component tests + headless Playwright contrast & visual regression screenshots at `1440px` and `390px`.
- **Acceptance criteria:** Zero WCAG AA contrast violations in `CodeViewer`, zero legacy dark card blocks on light canvas, zero horizontal overflow.

---

### GAP-08 — Pagination-Dependent KPIs (`10` vs `29`), Duplicate Logical IDs & Run Truncation
- **Gap ID:** `GAP-08`
- **Classification:** `DATA_INTEGRITY_BLOCKER`
- **Affected module:** `RulesCatalogView.vue`, `stores/rules.ts`, `routes/rules.py`, `GenerationRunDetailView.vue`, `WebhooksView.vue`
- **Exact source locator:** `frontend/src/views/RulesCatalogView.vue:90-119`; `frontend/src/stores/rules.ts:16,55-76`; `frontend/src/views/GenerationRunDetailView.vue:726`; `frontend/src/views/WebhooksView.vue:138-156`; `backend/api/routes/rules.py:101-139`
- **Current behavior:** `RulesCatalogView` sets `limit=10` and counts `activeRulesCount` over `items` (showing `10` instead of `29`), filters/searches only page 1 (`10` items), and checks dead `DRAFT` status. `WebhooksView` summarizes page-1 `20/80` rows. `GenerationRunDetailView` loads `limit=50`, hiding `4/54` runs. `9` `logical_rule_id`s appear twice each across `29` rows (`20` distinct IDs) with flat duplicate presentation.
- **Expected behavior:** Aggregate KPI counts come directly from backend totals/facets; search/filters run server-side; run detail catalog paginates or loads full list cleanly; `logical_rule_id` groups/badges clearly show version & generation origin.
- **Reproduction evidence:** `wp01_db_evidence_summary.json` (`29` `ACTIVE` rules, `9` duplicated `logical_rule_id`s); direct inspection of `RulesCatalogView.vue:90-119` & `GenerationRunDetailView.vue:726`.
- **Root cause:** Confirmed client-side KPI aggregation over paginated slices + missing backend facet summary & search params.
- **Severity:** HIGH
- **Scientific impact:** Misstates rule counts (`10` vs `29`) and confuses identical rule names generated from duplicate runs.
- **Operational impact:** Search misses rows on pages 2–3; oldest runs disappear from sidebar.
- **Proposed resolution:** Add server-side search/level/validation filters + full-corpus facet summary to `/rules` and `/webhook-deliveries`, group or badge `(logical_rule_id, version, generation_run_id)`, and pass explicit pagination/full limit in `GenerationRunDetailView`.
- **Dependencies:** `GAP-05`, `GAP-06`
- **Required tests:** FastAPI pagination/facet tests + Vitest tests asserting KPI totals remain `29` across page size `10`.
- **Acceptance criteria:** Page-1 of `/rules` displays `29` Active Rules (`100%` match with `/dashboard/summary`), server search finds page 2–3 items, and run sidebar paginates/reaches all `54+` runs.

---

### GAP-09 — Stale Cross-Store Refresh, Unsynced Ticket Statuses & Unseparated `53.7%` Cohort
- **Gap ID:** `GAP-09`
- **Classification:** `OBSERVABILITY_GAP`
- **Affected module:** `TicketsView.vue`, `stores/tickets.ts`, `GenerationRunsView.vue`, `DashboardQueryService`, `GenerationWorkflowService`
- **Exact source locator:** `frontend/src/stores/tickets.ts:185-209`; `frontend/src/views/TicketsView.vue:85-93`; `frontend/src/views/GenerationRunsView.vue:70-96`; `backend/api/routes/generation.py:218-248`
- **Current behavior:** Running generation from `/tickets` leaves `ticketsStore`, `generationRunsStore`, `rulesStore`, and `dashboardStore` stale until manual reload. `security_tickets.status` remains `INGESTED` (`32/40` in DB), while 5 dummy `TKT-8837..8841` rows hold `COMPLETED/GENERATING/QUEUED` with `0` runs. `/generation-runs` conflates frozen demos (`3`), controlled runs (`26`), external LLM (`0`), and intentional negative/recovery probes (`25` failed) into one `53.7%` rate.
- **Expected behavior:** Generation updates ticket status cleanly, invalidates dependent stores or offers immediate navigation to `/generation-runs/:id` / `/workspace`, and `/generation-runs` shows explicit cohort & provider_mode breakdowns.
- **Reproduction evidence:** `scratch/wp01_extra_audit_out.txt` (`32 INGESTED`, `TKT-8837..8841` `0` runs); `stores/tickets.ts:201`.
- **Root cause:** Confirmed missing ticket status transition in `GenerationWorkflowService`, missing cross-store refresh hooks, and missing cohort filter fields in `/generation-runs`.
- **Severity:** MEDIUM
- **Scientific impact:** Single aggregate `53.7%` rate obscures true pipeline pass rate by conflating recovery `LLM-OFF` test probes with production failures.
- **Operational impact:** Analysts must manually refresh `/dashboard` and `/tickets` after running generation.
- **Proposed resolution:** Transition `security_tickets.status` cleanly on generation completion/failure, trigger store refreshes + toast/link on generation finish, and expose cohort/mode/provider filters on `/generation-runs`.
- **Dependencies:** `GAP-01`, `GAP-08`
- **Required tests:** Backend ticket-status lifecycle integration test + frontend generation handoff test.
- **Acceptance criteria:** Completing generation updates ticket status and refreshes dashboard/catalog counts; `/generation-runs` breaks down `FROZEN_DEMO` vs `CONTROLLED` vs `EXTERNAL_LLM`.

---

### GAP-10 — Insufficient Independent Held-Out Dataset Diversity
- **Gap ID:** `GAP-10`
- **Classification:** `SCIENTIFIC_BLOCKER`
- **Affected module:** Prospective experiment registry & held-out benchmark fixtures
- **Exact source locator:** `docs/experiments/prospective_preflight/CASE_REGISTRY_AND_LEAKAGE_AUDIT.json:6-150`; `outputs/rule_evaluation/benchmark/benchmark_manifest.json`; `outputs/experiments/case_04_prospective_eval/PROSPECTIVE_CASE04_REPORT.md`
- **Current behavior:** All labeled benchmarks total `15` events (cases `01-03`) + `8` Tier-1 events (Case 04 under `ControlledDemoLLMProvider`, `25%` recall). `EXP-PROSP-01/02` are `DRY_RUN` reusing developmental tickets (`Case 01-03` + `schtasks` duplicate + `rundll32`).
- **Expected behavior:** Independent held-out evaluation suite spanning multiple OS/logsource categories and benign distractors, executed with real external LLM(s) under leakage isolation and preserved separate from APP-4.4D frozen archives.
- **Reproduction evidence:** Direct inspection of `CASE_REGISTRY_AND_LEAKAGE_AUDIT.json` (`EXPLORATORY_AND_NON_HELD_OUT`) and `benchmark_manifest.json`.
- **Root cause:** Confirmed historical scoping prior to runtime generalization testing.
- **Severity:** HIGH
- **Scientific impact:** External validity beyond prepared prototype tickets remains undemonstrated.
- **Operational impact:** Cannot benchmark generalized rules within UI/backend before thesis closure.
- **Proposed resolution:** Curate a new non-frozen held-out validation pack (`>= 12–15` unseen tickets + labeled telemetry events across >=4 logsource categories + negative controls) executed after `GAP-01`–`GAP-05` are implemented.
- **Dependencies:** `GAP-01`, `GAP-02`, `GAP-03`, `GAP-04`, `GAP-05`
- **Required tests:** Anti-leakage verification + paired actual LLM execution run.
- **Acceptance criteria:** Held-out suite passes anti-leakage checks, executes end-to-end with external LLM, and preserves all historical APP-4.4D hashes untouched.

---

### GAP-11 — Sidebar Typo & `/system-status` Alias
- **Gap ID:** `GAP-11`
- **Classification:** `UI_UX_GAP`
- **Affected module:** Navigation Sidebar & Router
- **Exact source locator:** `frontend/src/components/layout/AppSidebar.vue:95`; `frontend/src/router/index.ts:175-189`
- **Current behavior:** Sidebar label reads `"Settings & Setting Status"` linking to `/system` read-only view; `/system-status` falls through to `/dashboard` catch-all redirect.
- **Expected behavior:** Accurate `"System Status & Runtime"` label (and `/system-status` route alias) consistent with read-only diagnostics.
- **Reproduction evidence:** `AppSidebar.vue:95` & `router/index.ts:175-189`.
- **Root cause:** Typo and missing route alias.
- **Severity:** LOW
- **Scientific impact:** None.
- **Operational impact:** Minor navigation friction.
- **Proposed resolution:** Correct sidebar label string and add `/system-status` redirect to `/system`.
- **Dependencies:** `GAP-07`
- **Required tests:** Router navigation unit test.
- **Acceptance criteria:** `/system-status` resolves cleanly to `SystemStatusView` and sidebar text has zero typos.
