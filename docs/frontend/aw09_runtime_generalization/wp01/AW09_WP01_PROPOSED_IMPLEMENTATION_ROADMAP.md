# AW09-WP01 — Proposed Minimal Implementation Roadmap (WP01-F)

**Workstream:** `WP01-F — Minimal Scope Implementation Planning`  
**Execution Mode:** STRICT READ-ONLY AUDIT (Plan Only — Zero Changes Executed)  
**Date (UTC):** `2026-12-02`

---

## 1. Guiding Constraints

1. **Preserve All Frozen Baselines:** Zero modifications to `APP-4.4D`, `APP-4.4C-SUP V1–V3`, `AW-08` bundles, `outputs/rule_generation/examples/case_01..03`, `DashboardView.vue` / `ResearchExperiment.vue` visual acceptance, or `ThesisTemplate (2).docx`.
2. **Minimal Targeted Diff:** Fix root causes directly in existing services, schemas, routes, stores, and operational views without rewriting architecture or replacing SQLite/FastAPI/Vue/Pinia.
3. **Strict Stage Gate:** Require clean build + unit/integration tests + Playwright checks before running any bounded live external LLM verification.

---

## 2. Sequenced Work Packages (`WP02` – `WP04`)

### Phase `WP02A` — Core Generalization, KG Context Injection & Provider Hardening (Backend)
*Addresses `GAP-02`, `GAP-03`, `GAP-04`, and backend parts of `GAP-01`.*
1. **Fix KG Fusion & Context Injection (`GAP-02`):**
   - Update `EvidenceFusionService` so `GraphExpansionService` discovered IDs receive calibrated `graph_relevance_score` / path support rather than `(0.0, 0.0)`.
   - Add bounded `graph_paths` / `kg_triples` field to `DetectionGenerationContext` (`context_models.py`, `context_assembler.py`) and render inside `<UNTRUSTED_SECURITY_DATA>` in `DetectionPromptBuilder`.
   - Remove hardcoded `"kg_triples_injected_count": 0` in `generation_workflow_service.py:1069-1071` and record actual injected count + prompt exposure diff.
2. **Expand Grounding Contract & Observable Extractor (`GAP-03`):**
   - Replace mutually exclusive `if/elif` in `GroundingContractAdapter` with a multi-category schema registry (`process_creation`, `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`, `authentication`).
   - Exclude executable/script filename suffixes (`.exe`, `.dll`, `.sys`, `.bat`, `.ps1`, `.vbs`) from `ObservableExtractor.DOMAIN_PATTERN`.
3. **External LLM Grounding Alignment & Bounded Repair (`GAP-04` & `GAP-01` Backend):**
   - Align `DetectionSpecValidator` / `DetectionPromptBuilder` rules on optional `log_source.service` (`sysmon`, `powershell`, `security`) so valid LLM drafts are not needlessly rejected at Stage 9.
   - Enable `max_repair_attempts=1` (`RepairPromptBuilder`) cleanly in `GenerationWorkflowService` with `DraftRevisionAttemptRecord` persistence and strict anti-leakage checks.
   - Expose explicit `provider_class` / `provider_mode` / `model_identifier` top-level on `GenerationRunResponse` and refine `/capabilities` so `AVAILABLE_CONTROLLED` is clearly separated from `EXTERNAL_LIVE_AVAILABLE`.

### Phase `WP02B` — Backend API Contract Completion & Data Integrity (`GAP-05`, `GAP-06`, `GAP-08`, `GAP-09`)
1. **Resolve `PRQ-API-02` & Replay Dataset Flexibility (`GAP-05`):**
   - Add `GET /api/v1/evaluation-runs` and `GET /api/v1/replay-runs` (paginated, filterable by `rule_id`, status, search).
   - Remove `case_id in rule_rec.logical_rule_id.lower()` heuristic in `replay_workflow_service.py:169`.
   - Add optional `telemetry_source` / non-frozen dataset selector to `POST /rules/{id}/replay-runs` (supporting existing `devicefileevents.jsonl` and new non-frozen labeled validation packs without touching Case 01–03 fixtures).
2. **Resolve `PRQ-API-01` (`GAP-06`):**
   - Add `GET /api/v1/activity` synthesizing read-only chronological operational activity across tickets, runs, rules, replays, and evaluations, completely decoupled from `webhook_deliveries`.
3. **Rule Catalog & Generation Cohort Facets (`GAP-08`, `GAP-09`):**
   - Add server-side `search`, `level`, `validation_status`, and aggregate status counts (`total_active`, `total_invalid`, `distinct_logical_rules`) to `GET /api/v1/rules`.
   - Add `mode`, `generation_architecture`, and cohort/provider summary facets to `GET /api/v1/generation-runs`.
   - Update `security_tickets.status` cleanly when generation runs complete or fail.

### Phase `WP02C` — Operational Frontend UI/UX Harmonization & Lifecycle Integration (`GAP-06`, `GAP-07`, `GAP-08`, `GAP-09`, `GAP-11`)
1. **Fix Contrast & Dark Legacy Styling (`GAP-07`):**
   - Fix `CodeViewer.vue` contrast (`#E2E8F0` / `#94A3B8` on `#0F172A`), replace `--bg-canvas` on `GenerationRunsView.vue:724`, update `FilterSelect.vue`, and migrate legacy dark CSS blocks in `RulesCatalogView.vue`, `RuleDetailView.vue`, `GenerationRunDetailView.vue`, `EvaluationView.vue`, `WebhooksView.vue`, and `SystemStatusView.vue` to `THEME_V05_LIGHT_GLASSMORPHISM`.
2. **Remove `PRQ-API-01/02` Workarounds & Fix KPI Bugs (`GAP-05`, `GAP-06`, `GAP-08`, `GAP-09`, `GAP-11`):**
   - Wire `/evaluation` to `GET /api/v1/evaluation-runs`, `GET /api/v1/replay-runs`, and searchable `GET /api/v1/rules` picker (removing hardcoded `37ef869b...` live pill).
   - Wire `/activity` to `GET /api/v1/activity` and fix `deliveryFailureCount` so disabled webhooks show `0` HTTP failures.
   - Fix `/rules` KPIs to read server full-corpus counts, show `(logical_rule_id, version)` clearly, fix `/generation-runs/:runId` sidebar pagination, fix cross-store refresh after `TicketsView` generation, and fix `"Settings & Setting Status"` -> `"System Status"` + `/system-status` alias.

### Phase `WP03` — Controlled Live LLM & Held-Out Benchmark Verification (`GAP-10`)
- After offline tests pass with zero regressions and `APP-4.4D` integrity stays `100%` unchanged, construct a non-frozen held-out evaluation pack (`>= 12–15` unseen multi-category tickets + labeled telemetry) and run a tightly budgeted paired (`FLAT_RETRIEVAL_NO_KG` vs `KG_ASSISTED`) external LLM experiment inside the live application + verification scripts, proving end-to-end generalization from New Ticket -> Live LLM -> Sigma Rule -> Replay -> Evaluation -> Activity -> Dashboard.
