# FINAL06E-R1 — Generation Runs & Detection Rules Library Report (R5–R6)

- **Generation Runs (`GenerationRunsView.vue` & `frontend/src/components/generation/RunDetailTabsPanel.vue`):**
  - Created reusable `RunDetailTabsPanel.vue` rendering the 4 tabs (`overview`, `stages`, `artifacts`, `diagnostics`).
  - Grouped the 12 canonical stages into 4 generation phases (`01–03 Intake & Enrichment`, `04–07 Evidence & Context`, `08–09 Selection & Verification`, `10–12 Compilation & Validation`).
  - Reconciled `Recorded Terminal Stage` vs `Last Executed Stage`, and counted `Executed Success`, `Skipped`, and `Failed` separately so `SKIPPED` stages are never counted as successful completions.
  - Updated `GenerationRunsView.vue` table origin/status badges to use `executionPresentation.ts`.
- **Detection Rules Library (`RulesCatalogView.vue` & `SearchField.vue`):**
  - Fixed dark slate background in `SearchField.vue` (`rgba(15, 23, 42, 0.6)`) to Azure Lavender light styling (`#FFFFFF` background, `#DCE3F5` border, `#303F69` text, `#4F67D8` focus ring).
  - Aligned search + Status/Origin filters horizontally to the right of the `Rule Library` heading.
  - Replaced duplicated full-YAML `CodeViewer` in the `Detection Logic` tab with structured logsource, condition, predicate count, and `detection:` block summary, keeping the full YAML in `Sigma YAML`.
  - Distinguished `FROZEN SCIENTIFIC / HISTORICAL LEDGER EVALUATION` from `OPERATIONAL APPLICATION EVALUATION` in the `Evaluation` tab.
