# FINAL06E Cross-Module Data Corrections

1. **Dashboard vs Generation Runs Counts:** Both now reconcile against `generation_runs` (`11` total in `app_ollama_smoke.db`: `4 COMPLETED + 4 SUCCEEDED + 2 ABSTAINED + 1 FAILED`). `Successful Runs` displays `8` (`4 COMPLETED + 4 SUCCEEDED`) with explicit breakdown.
2. **Execution Origin Accounting:** `run_origin_breakdown` and `GenerationRunsView.vue` reconcile all `11` runs (`4 LIVE_GENERATION + 3 FROZEN_DEMO + 4 FROZEN_E2_RESEARCH_REPLAY`).
3. **Benchmark Cohort Separation:** Dashboard distinguishes `Legacy APP-4.4D: 3` from `E2 Research Cohort: 16`.
4. **Frozen E2 Rule Origin (`LR-E2-M3-*`):** Resolved via `generation_run.mode` on `GET /api/v1/rules` (`FROZEN_E2_RESEARCH_REPLAY` for all 4 `LR-E2-M3-*` rules, `LIVE_GENERATION` for `LR-TKT-FINAL04C-SMOKE-003`, `FROZEN_DEMO` for `LR-WIN-PS-001`, `LR-WIN-SCHTASKS-002`, `LR-NET-C2-003`).
5. **Persisted Ticket Pipeline Runs:** `TicketInspectorDrawer.vue` queries `GET /api/v1/generation-runs?ticket_id={uuid}` with `runsRequestSeq` race protection instead of relying solely on session-only `lastGenerationRun`.
6. **Startup Folder Dual-Run Boundary:** Both runs for `469940de-89e4-5182-b9d0-cbbfdc2b8514` (`d1ef1cdd` `FROZEN_E2_RESEARCH_REPLAY` `SUCCEEDED` and `2ba17182` `LIVE_GENERATION` `ABSTAINED`) remain preserved independently without attaching historical rules to the abstained run.
