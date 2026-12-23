# FINAL06E Operational UI Audit

## 1. Purpose

Pre-implementation inventory of all operational SigmaGen frontend views, routes, stores, shared primitives, and backend endpoints ahead of `FINAL06E` UI harmonization (E1–E5).

## 2. Operational Route & Component Inventory

| Module | Route | Primary View | Current UI Defects / Harmonization Scope |
| --- | --- | --- | --- |
| Dashboard | `/dashboard` | `frontend/src/views/DashboardView.vue` | Upper dashboard staggered workflow cards & hero need harmonization into compact 5-phase aligned workflow; Benchmark Cases count (`3`) does not distinguish Legacy (3) vs E2 (16); `completed_generation_count` omits `SUCCEEDED` & `ABSTAINED`. |
| Security Tickets & Ticket Inspector | `/tickets` | `frontend/src/views/TicketsView.vue` | Oversized hero; narrow right-side inspector drawer instead of centered near-full-screen modal (`BenchmarkCaseDetailModal.vue` pattern); Pipeline Runs tab only reads `ticketsStore.lastGenerationRun` instead of persisted runs for the selected ticket. |
| Analysis Workspace (Phases 1–5) | `/workspace` | `frontend/src/views/AnalysisWorkspaceView.vue` | Needs harmonized Azure Lavender light presentation across Phases 1–5 while preserving `task03j_e2_brgdg_v1` bindings, Phase 1–5 E2 artifacts, and Phase 5 independent evaluation. |
| Generation Runs | `/generation-runs`, `/generation-runs/:runId` | `frontend/src/views/GenerationRunsView.vue`, `GenerationRunDetailView.vue` | Wave hero; `COMPLETED` KPI omits `SUCCEEDED` (`4+4=8`); origin pills (`LIVE_GENERATION` + `FROZEN_DEMO` = `7`) omit `FROZEN_E2_RESEARCH_REPLAY` (`4`), failing to sum to `11`. |
| Detection Rules | `/rules`, `/rules/:ruleId` | `frontend/src/views/RulesCatalogView.vue`, `RuleDetailView.vue` | Narrow master-detail layout instead of full-width Rule Library + centered 6-tab Rule Detail Modal; line 574 falsely labels `LR-E2-M3-*` rules (`authoritative_case_id === null`) as `LIVE_GENERATION (E2)` instead of `FROZEN_E2_RESEARCH_REPLAY`. |
| Replay & Evaluation | `/evaluation` | `frontend/src/views/EvaluationView.vue` | Oversized hero; needs research-consistent evaluation workspace with searchable rule selector, Replay & Ground Truth tabs, and centered 4-tab result detail modals. |

## 3. Shared Primitives Inventory (`frontend/src/components/common/`)

Existing reusable primitives: `AppButton.vue`, `AppDialog.vue`, `AppTabs.vue`, `CodeViewer.vue`, `DataTable.vue`, `DisclosureSection.vue`, `EmptyState.vue`, `ErrorPanel.vue`, `FilterSelect.vue`, `IconButton.vue`, `LoadingSkeleton.vue`, `MetricCard.vue`, `PageHero.vue`, `PanelCard.vue`, `PrimaryButton.vue`, `SearchField.vue`, `SecondaryButton.vue`, `SigmaGenLogo.vue`, `StatusBadge.vue`, `TechnicalDrawer.vue`.

## 4. Reference Modules (Preserved)

- Research Experiment (`/research`, `ResearchExperiment.vue`, `E2OverviewTab.vue`..`E2ReproducibilityTab.vue`)
- Benchmark Library (`/cases`, `AuthoritativeCasesView.vue`, `BenchmarkCaseDetailModal.vue`)
