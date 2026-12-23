# FINAL06E-R1 — Shared Status & Origin Presentation Reconciliation (R1)

- Implemented centralized presentation adapter in `frontend/src/utils/executionPresentation.ts`:
  - `isSuccessfulRunStatus()` / `normalizeRunStatus()` / `getRunStatusPresentation()`: maps both `COMPLETED` and `SUCCEEDED` to `SUCCESS` (`green`), `ABSTAINED` to `ABSTAINED` (`amber`), `FAILED` to `FAILED` (`red`), `RUNNING`/`PENDING` to `ACTIVE` (`blue`), and unknown values to `UNKNOWN` (`slate`).
  - `normalizeExecutionOrigin()` / `getExecutionOriginPresentation()` / `resolveRuleOriginKey()`: distinguishes `LIVE_GENERATION`, `FROZEN_E2_RESEARCH_REPLAY`, `FROZEN_DEMO`, and `UNKNOWN` without inferring origin from ID prefixes.
  - `getEvaluationAvailabilityPresentation()`: distinguishes live/synthetic evaluations from historical ledger projections.
- Applied across:
  - `frontend/src/views/DashboardView.vue` (Recent Generation Runs table & mobile cards status icons; Runs Distribution donut & legend).
  - `frontend/src/views/GenerationRunsView.vue` (origin and status badges in table and modal).
  - `frontend/src/components/tickets/TicketInspectorDrawer.vue` (persisted pipeline runs list).
  - `frontend/src/components/generation/RunDetailTabsPanel.vue` (overview & diagnostics).
