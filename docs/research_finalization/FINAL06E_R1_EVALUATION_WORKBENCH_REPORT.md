# FINAL06E-R1 — Replay & Evaluation Workbench Redesign Report (R7)

- Target: `frontend/src/views/EvaluationView.vue`
- **2-Column Master-Detail Layout:** Updated `.workbench-two-col` to `minmax(260px, 28%) minmax(0, 72%)` (25–30% history list / 70–75% selected result panel) on desktop, stacking cleanly on mobile.
- **Historical Ledger Projection vs Live Telemetry Replay:** Added `isHistoricalLedgerReplay` detection (`FINAL01_285_EVENT_LEDGER` / `FROZEN`) so historical ledger projection rows are explicitly labeled `Recorded Historical Ledger Outcomes` rather than live raw telemetry replay.
- **Event Outcome Classification (`NO_MATCH` / `TN` Fix):** Replaced unconditional `ALERT #{{ idx + 1 }}` rendering on `raw_matches` with `isReplayAlertMatch()` and `formatReplayOutcomeLabel()` so only `MATCH` rows are labeled `ALERT · MATCH #...`, while `NO_MATCH` / `TN` rows render as `NO_MATCH #...` and `INDETERMINATE` rows render as `INDETERMINATE #...`.
- **Nullable `ev.matched` Fix:** Replaced `ev.matched ? 'MATCH' : 'NO_MATCH'` in the Evaluation Detail Modal with explicit `ev.engine_status || (ev.matched === true ? 'MATCH' : ev.matched === false ? 'NO_MATCH' : ... : 'UNKNOWN')`.
