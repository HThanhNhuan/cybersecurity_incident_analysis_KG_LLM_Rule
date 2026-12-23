# FINAL06E Module Implementation Plan

## Execution Sequence (Pending Researcher Approval)

1. **Shared Primitives (`frontend/src/components/common/`):**
   - Add `CompactModuleHeader.vue` and `CenteredDetailModal.vue` (reusing `BenchmarkCaseDetailModal.vue` accessibility & Teleport patterns without modifying Benchmark Library behavior).
2. **Checkpoint E1 — Dashboard & Security Tickets:**
   - `DashboardView.vue` (upper section only, preserving Authoritative Benchmark Cases and lower sections): compact welcome header (`New Investigation`, `Open Investigation`), aligned 5-phase workflow (`1. Incident Intake [1–3]`, `2. Intelligence & Evidence [4–7]`, `3. Detection Proposal [8]`, `4. Verification & Sigma Rule [9–12]`, `5. Detection Evaluation [independent]`), and reconciled operational + Legacy (3) vs E2 (16) benchmark counts.
   - `TicketsView.vue`: compact header, Incident Registry moved near top, expandable secondary analytics, and authoritative origin filter only where persisted.
3. **Checkpoint E2 — Ticket Inspector & Analysis Workspace:**
   - Replace narrow right-side Ticket Inspector with centered 4-tab modal (`Report Content`, `Observables & Techniques`, `ST-1 Quality Gate`, `Pipeline Runs`) bound to persisted `generation_runs` for the selected ticket (fixing empty Pipeline Runs).
   - Harmonize `AnalysisWorkspaceView.vue` Phases 1–5 using light-theme cards, E2 mechanism walkthrough (Phase 3), compilation/verification separation (Phase 4), and Benchmark-consistent confusion matrix & event ledger (Phase 5).
4. **Checkpoint E3 — Generation Runs:**
   - `GenerationRunsView.vue`: compact header, reconciled KPI & origin totals (`COMPLETED + SUCCEEDED + FAILED + ABSTAINED + RUNNING = total`, `LIVE_GENERATION + FROZEN_DEMO + FROZEN_E2_RESEARCH_REPLAY = total`), full-width registry, and centered Run Detail modal (preserving `/generation-runs/:runId` deep link).
5. **Checkpoint E4 — Detection Rules:**
   - `RulesCatalogView.vue`: full-width Rule Library + centered 6-tab Rule Detail Modal (`Overview`, `Detection Logic`, `Sigma YAML`, `Verification`, `Provenance`, `Evaluation`), fixing `LR-E2-M3-*` origin attribution (`FROZEN_E2_RESEARCH_REPLAY` vs `LIVE_GENERATION`).
6. **Checkpoint E5 — Replay & Evaluation:**
   - `EvaluationView.vue`: compact evaluation workspace with searchable rule selector, `Telemetry Replay` & `Ground Truth Evaluation` tabs, approved dataset selector, and centered 4-tab result detail modals.
7. **Checkpoint E6 — Regression & Visual Acceptance:**
   - Backend + Frontend Vitest, `vue-tsc --noEmit`, `vite build`, DB/artifact invariance verification, and browser screenshot inspection.
