# FINAL-05D-R2 Benchmark Library Visual Acceptance Checklist

> Status: **PENDING LIVE BROWSER VISUAL INSPECTION** (verified via TypeScript check, Vite build, and mounted Vitest component tests; responsive viewport visual inspection at 1920px, 1440px, 1280px, and 768px to be confirmed in the live browser).

## 1. Visual & Responsive Checks (1920px, 1440px, 1280px, 768px)
- [ ] Compact header renders `Benchmark Library` and `Explore reproducible cybersecurity research cases.` in Azure Lavender light theme with no dark cards or oversized wave hero.
- [ ] Summary cards (`Total Research Cases: 16`, `Positive Cases: 15`, `Compiled Rules: 13`, `Abstained Cases: 3`) and compact `Generation Outcomes` / `Cohort Composition` charts align cleanly.
- [ ] `.e2-cohort-table` renders with generous cell padding (`16px`), zero overlapping columns, readable non-monospace titles, and separate `Provisional Alignment` and `Provisional Scope` columns.
- [ ] At `768px`, `.e2-table-wrap` scrolls horizontally cleanly without overflowing the application shell, and the `Cards` view switch renders responsive cards.

## 2. Functional & Scientific Semantics Checks
- [ ] `NON_DETERMINATE_ONLY` displays `No determinate event outcomes` (never `0/0/0/0`).
- [ ] Clicking `Inspect` opens the Selected Case Inspector without calling `POST /api/v1/cases/e2-research/{case_id}/open`.
- [ ] Clicking `Open in Analysis Workspace` invokes `openFrozenE2` once and navigates to `/workspace?runId=...&caseId=...`.
- [ ] Switching to `Legacy Frozen Demo` displays the 3 historical APP-4.4D cases with the `Historical APP-4.4D Demonstration Data (f38dd00)` notice.
