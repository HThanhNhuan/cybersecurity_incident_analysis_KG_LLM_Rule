# FINAL06E-R1 — Ticket Inspector Content Redesign Report (R3)

- Target: `frontend/src/components/tickets/TicketInspectorDrawer.vue`
- **Observables & Techniques tab:**
  - Added conditional `Recorded Process Relation` (`ParentImage → Image`) visualization rendered only when both parent and child process observables exist.
  - Kept structured observable cards primary and collapsed raw `observables.json` inside a toggle (`Raw Observables JSON`).
- **ST-1 Quality Gate tab:**
  - Restricted the colored score ring so `N/A` (`qualityScore === null`) renders on a neutral slate surface instead of a full colored gauge.
  - Distinguished `Recorded warnings` (`0` vs `Not recorded in payload`) and clearly labeled ticket-level gate records separately from Stage 2.
- **Pipeline Runs tab:**
  - Added `formatRunDuration`, `getExecutionOriginPresentation`, and `getRunStatusPresentation`, plus explicit rule availability (`Rule: <id>` vs `No rule generated`), keeping `Open Analysis Workspace` and `View Run Details` separate.
