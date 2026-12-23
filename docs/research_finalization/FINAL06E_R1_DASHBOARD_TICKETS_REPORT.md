# FINAL06E-R1 — Dashboard & Security Tickets Harmonization Report (R2)

- **Dashboard (`frontend/src/views/DashboardView.vue` & `frontend/src/components/dashboard/DetectionWorkflow.vue`):**
  - Removed duplicate primary shortcut pills/buttons in the compact welcome header so `New Investigation` and `Open Investigation` appear cleanly once, with `Benchmark Library` and context-sensitive recovery actions on the right.
  - Fixed `completedRunsCount` in the Runs Distribution SVG donut to aggregate `successful_generation_count` (`COMPLETED` + `SUCCEEDED` = 8), eliminating the bug where 4 `SUCCEEDED` runs were grouped into `Other` and displayed with red failure icons in Recent Generation Runs. Added an amber SVG arc for `ABSTAINED` runs.
  - Added desktop sequential arrow connectors (`→`) between Phases 01–04 and a dashed separator before independent Phase 05 (`Detection Evaluation`) in `DetectionWorkflow.vue`.
- **Security Tickets (`frontend/src/views/TicketsView.vue` & `TicketInspectorDrawer.vue`):**
  - Preserved Registry-first layout and separated operational ticket/run counts from the frozen 16-case E2 research cohort.
