# AW09-WP01 — Operational UI/UX & Styling Gap Report (WP01-E)

**Workstream:** `WP01-E — Operational UI/UX & API Contract Audit`  
**Baseline Design Standard:** `THEME_V05_LIGHT_GLASSMORPHISM` (`tokens.css` — Sky `#7CC4FA` / Lavender `#A794F8` / Glacier `#84DCE8` canvas, frosted white panels `rgba(255,255,255,0.75)`, `#0B1D43` primary ink, `#2563EB` accent, exhibited by `DashboardView.vue`, `TicketsView.vue`, `AnalysisWorkspaceView.vue`, `ResearchExperiment.vue`)  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**Date (UTC):** `2026-12-02`

---

## 1. Cross-Cutting Visual & Accessibility Defect: `CodeViewer.vue` Dark-on-Dark Contrast Failure

- **Exact Locators:** `frontend/src/styles/tokens.css:29, 46-47, 50` + `frontend/src/components/common/CodeViewer.vue:129-225`
- **Root Cause:** During migration to `THEME_V05_LIGHT_GLASSMORPHISM`, `tokens.css` switched text tokens to dark navy/slate ink (`--color-text-primary: #0B1D43`, `--color-text-secondary: #475569`, `--color-text-dim: #64748B`), **but kept `--bg-code: #0F172A` dark slate**. `CodeViewer.vue` uses `background: var(--bg-code)` (`#0F172A`) and `background: rgba(11, 16, 36, 0.85)` alongside `color: var(--color-text-secondary)` (`#475569` on `#0F172A` ≈ `2.3:1` contrast) and `.file-name { color: var(--color-text-primary); }` (`#0B1D43` on `#0B1024` ≈ `1.2:1` contrast!).
- **Blast Radius:** Every YAML, JSON, and SPL preview using `CodeViewer` across `/rules`, `/rules/:ruleId`, `/generation-runs/:runId`, `/evaluation`, `/tickets` drawer, and `/system` suffers severe WCAG AA contrast failure (`~1.2:1–2.3:1`). Related dark hardcoded backgrounds also appear in `FilterSelect.vue:113` (`background: #0B1024`), `PipelineStepper.vue:541` (`#0f172a`), `GraphInspector.vue:525` (`#0F172A`), and `ScientificEvidenceInspector.vue:664`.

---

## 2. Route-by-Route UI/UX & Functional Audit

### 2.1 `/generation-runs` (`GenerationRunsView.vue`, `stores/generationRuns.ts`)
- **Canvas Input Bug (`GenerationRunsView.vue:724`):** `.search-input` sets `background: var(--bg-canvas, #F8FAFC);`, which resolves `tokens.css:15` `--bg-canvas` (`linear-gradient(135deg, #7CC4FA 0%, #A794F8 50%, #84DCE8 100%)`), rendering the search bar with the full page gradient inside the text field!
- **Cohort & Provenance Opacity (`lines 70-96, 260-288`):** Shows `54 Total / 29 Completed / 25 Failed / 53.7%` without separating `FROZEN_DEMO` (`3`), `CONTROLLED_TEST_PROVIDER` (`28`), external LLM (`0`), or negative/offline test fixtures (`10+` intentional blocker tickets). The `ControlledDemoLLMProvider` vs external LLM distinction is hidden from the main runs table (no `provider_mode` / `model_identifier` column).
- **Sample Coupling Beyond 100 Rows (`line 209`):** Passes `limit: 100` cleanly today (`54 <= 100`), but `completedRunsCount`/`failedRunsCount` and client-side status/arch filters break once DB runs exceed `100` without server aggregation/filtering.

### 2.2 `/generation-runs/:runId` (`GenerationRunDetailView.vue`)
- **Mixed Dark Legacy Sidebar (`lines 2716-2900`):** Left sidebar `.runs-catalog-card`, `.catalog-search-input`, `.catalog-select`, `.run-catalog-item` render in dark navy cyberpunk glass (`rgba(13, 20, 38, 0.78)`, `rgba(15, 23, 42, 0.85)`, `#a855f7` neon purple active gradients) sitting abruptly inside the V05 light app frame, alongside dark emerald/slate detail cards (`lines 3429, 3521`).
- **Silent Sidebar Truncation (`line 726`):** `onMounted` calls `generationRunsStore.loadRunsList()` with **no `limit`**, defaulting to `50` (`stores/generationRuns.ts:84`) — hiding the oldest `4` of `54` DB runs from the sidebar.
- **Unresolved Provider & Failed Stage Visibility:** Step 8 shows `ControlledDemoLLMProvider` inside raw JSON metadata unless inspected, while run-detail overview cards need prominent `Provider Mode` (`CONTROLLED_TEST_PROVIDER` vs `EXTERNAL_LIVE_PROVIDER`) and actionable retry/repair diagnostics for `SPEC_VERIFIED` failures.

### 2.3 `/rules` & `/rules/:ruleId` (`RulesCatalogView.vue`, `RuleDetailView.vue`, `stores/rules.ts`)
- **Pagination-Dependent KPIs (`RulesCatalogView.vue:90-119`, `stores/rules.ts:16`):** `limit=10` causes `activeRulesCount` (`items.filter(r => r.status === 'ACTIVE').length`) to report **`10`** while `total=29`. Also checks dead `status === 'DRAFT'` (`line 99`; backend enum is `ACTIVE | INVALID`).
- **Repeated `logical_rule_id`s Without Version Grouping (`29` rows -> `20` distinct IDs):** `9` logical rule IDs appear twice as separate ungrouped rows in the flat catalog (`LR-LIVE-005`, `LR-RECOVERY-DUP-*`, `LR-TICKET-LLM-001`, etc.), cluttering catalog browsing without version collapsing or `(logical_rule_id, version)` grouping.
- **Pervasive Dark Legacy Surfaces:** `RulesCatalogView.vue` (`lines 1049, 1094, 1212, 1308, 1344, 1367, 1524, 1600, 1649, 1657, 1683, 1701, 1759`) uses dark `rgba(13, 20, 38, 0.78)` master-detail cards, dark purple neon glow buttons (`#a855f7`), `text-slate-100` titles (`line 695`), dark popover dropdowns, plus dark-on-dark `CodeViewer.vue` YAML (`lines 807-812`). `RuleDetailView.vue` (`lines 961, 990, 1027, 1095, 1154, 1247, 1326`) similarly uses dark `rgba(15, 23, 42, ...)` boxes.
- **Layout Overflow Risk (`line 1199`):** `.rules-master-detail-grid` enforces `minmax(540px, 1.2fr) minmax(460px, 1fr)` below `1200px` fallback (`1016px`+ min width before collapsing), tight on narrow viewports with multi-column table.
- **Cross-Navigation Gaps:** No direct button in `RulesCatalogView.vue` inspector actions to jump directly to `/evaluation?ruleId=<id>` (check `RuleDetailView` vs `RulesCatalogView` — `RulesCatalogView:748` links `Related Ticket` generically to `/tickets` without `?ticket_id=...`!).

### 2.4 `/evaluation` (`EvaluationView.vue`, `stores/evaluationWorkbench.ts`)
- **`PRQ-API-02` Contract Blocker (`lines 571-581`):** Global evaluation ledger unavailable (`GET /api/v1/evaluation-runs` missing); forces manual UUID paste or 4 hardcoded preset pills (`lines 667-701`, including `37ef869b-4d0f-410b-a62d-2a8912fa8533` live certutil UUID coupled to `data/app.db`).
- **Empty State & Custom Rule Dead-End:** Evaluating any custom generated rule returns `GROUND_TRUTH_UNAVAILABLE` with no custom telemetry/label selection or comparison workflow.
- **Legacy Dark Fragments (`lines 1367, 1524, 1543, 1694, 1890`):** Dark `rgba(15, 23, 42, 0.85)` containers (e.g. `.process-strip-container` in light `PageHero`) and dark-on-dark `CodeViewer` previews.

### 2.5 `/activity` (`ActivityFeedView.vue`, `stores/activity.ts`)
- **`PRQ-API-01` Contract Blocker (`lines 161-179`):** Displays `PRQ-API-01: NOT_IMPLEMENTED_PREREQUISITE` for missing `GET /api/v1/activity`, backed solely by `webhook-deliveries?limit=100` (`80` total rows).
- **Misleading `"Delivery Failures: 19"` Metric (`ActivityFeedView.vue:269-275`, `stores/activity.ts:116-117`):** Displays `19` under label `"Delivery Failures"` / `"Dispatches with status FAILED or error"` alongside `"HTTP Delivery Attempts: 0"` and `"Deliveries Attempted: 0"`, directly contradicting reality (`0` HTTP dispatches attempted; all `80` records have `delivery_status='DISABLED'`; the `19` items are `generation.failed` pipeline events).
- **No Pagination Controls:** Hardcodes `limit: 100, offset: 0` (`stores/activity.ts:129`), truncating records if DB exceeds `100` events.
- **Dark Button Hex (`lines 955, 965`) / Legacy Banner Styling:** Minor V05 styling inconsistencies, and evaluation/replay rows link generically to `/evaluation` (`line 89`) rather than `/evaluation?ruleId=<rule_id>`.

### 2.6 `/webhooks` (`WebhooksView.vue`, `stores/webhooks.ts`)
- **Sample-Scoped KPIs on Page-1 (`WebhooksView.vue:138-156`, `stores/webhooks.ts:15`):** `limit=20` causes `failedCount`/`disabledCount`/`totalHttpAttemptsSample` to summarize only `20 / 80` rows while hero displays `TOTAL DELIVERIES = 80`.
- **Misleading Active Flow Pills (`WebhooksView.vue:201-221, 810-820`):** Dark `.flow-pill` pills (`rgba(15, 23, 42, 0.7)`) highlight `1 Event Trigger -> 2 HMAC Signature -> 3 SSRF Validation` with glowing cyan `.active` even when dispatcher is `DISABLED` and `attempt_count = 0` on all `80` rows (`HMAC` signing & HTTP dispatch never executed).
- **Generic Replay/Eval Resource Link (`line 173`):** Navigates to `/evaluation` without passing resource context.

### 2.7 `/cases` (`AuthoritativeCasesView.vue`)
- **Benchmark Preservation:** Overall V05 light glassmorphism styling is clean (`#EFF6FF`, `#FFFFFF`), and APP-4.4D frozen evidence panels preserve benchmark boundaries cleanly without mixing prospective runs. Minor SVG inline fills (`rgba(34, 211, 238, 0.12)`) and dark accents remain minor aesthetic items only.

### 2.8 Settings & System Status (`/system`, `SystemStatusView.vue`, `AppSidebar.vue:95`)
- **Route & Label Mismatch:** Route is `/system` (visiting `/system-status` falls through `router/index.ts:187-189` catch-all redirect to `/dashboard`!). Sidebar item (`AppSidebar.vue:95`) reads **`"Settings & Setting Status"`** (typo `"Setting Status"`), yet `SystemStatusView.vue` is strictly read-only (`/health` + `/capabilities`) with zero configuration settings controls.
- **Capabilities Surface Ambiguity (`SystemStatusView.vue:72-88`, `routes/system.py:85-93`):** Backend returns `live_generation.status = "AVAILABLE"` when `ControlledDemoLLMProvider` is active (`AVAILABLE_CONTROLLED`). Diagnostic JSON modal renders via unreadable `CodeViewer.vue`.
