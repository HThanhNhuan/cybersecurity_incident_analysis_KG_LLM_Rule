# FINAL06E Cross-Module Data Reconciliation

Read-only audit of `data/app_ollama_smoke.db` and codebase bindings for all six Section 8 discrepancies:

1. **Dashboard `10` vs Generation Runs `11`:**
   - `data/app_ollama_smoke.db` currently contains **11** `generation_runs`: the 11th run (`2ba17182-411b-4fa6-864b-bc0123930691`, `LIVE_GENERATION`, `ABSTAINED`, `started_at: 2026-12-09 10:15:14.680108`) on `Startup Folder Persistence File Drop` (`469940de-89e4-5182-b9d0-cbbfdc2b8514`) was created later than the earlier 10-run screenshot. Both `DashboardQueryService.get_summary()` (`self.gen_repo.count()`) and `/generation-runs` read the same table (`11` rows at the same point in time).
2. **Generation Runs outcome & origin categories not summing to `11`:**
   - Actual DB statuses: `COMPLETED` (`4`), `SUCCEEDED` (`4`), `ABSTAINED` (`2`), `FAILED` (`1`) = **`11`**. `GenerationRunsView.vue:90` only counts `status === 'COMPLETED'`, omitting the 4 `SUCCEEDED` runs (`4+1+2 = 7 != 11`).
   - Actual DB modes: `FROZEN_DEMO` (`3`), `LIVE_GENERATION` (`4`), `FROZEN_E2_RESEARCH_REPLAY` (`4`) = **`11`**. `GenerationRunsView.vue:122–125` only counts `LIVE_GENERATION` and `FROZEN_DEMO`, omitting `FROZEN_E2_RESEARCH_REPLAY` (`4+3 = 7 != 11`).
3. **Dashboard Benchmark Cases displaying `3` without distinguishing cohorts:**
   - Legacy `APP-4.4D` authoritative cases = **`3`** (`case_01..case_03`), whereas frozen `E2` research cases = **`16`** (`pub_01..syn_08`). Dashboard must distinguish Legacy (`3`) vs E2 (`16`) cohorts.
4. **E2-named persisted rules (`LR-E2-M3-*`) labeled `LIVE_GENERATION`:**
   - All four `LR-E2-M3-*` rules (`3a092fee...`, `363c4b4d...`, `501e6dc7...`, `5d9219d5...`) link via `generation_run_id` to `FROZEN_E2_RESEARCH_REPLAY` (`SUCCEEDED`) runs, NOT `LIVE_GENERATION`. `RulesCatalogView.vue:574` checks `activeRule.authoritative_case_id ? 'FROZEN_DEMO' : 'LIVE_GENERATION (E2)'`, misclassifying any rule with `authoritative_case_id: null`.
5. **Ticket Inspector Pipeline Runs appearing empty for a ticket with a persisted rule:**
   - `TicketsView.vue:286` passes `:last-generation-run="ticketsStore.lastGenerationRun"` (in-memory session state only), rather than querying persisted `generation_runs` for the selected `ticket_id`.
6. **Startup Folder workspace showing `LIVE_GENERATION`, `ABSTAINED`, and `NOT_RECORDED` provider:**
   - Ticket `469940de-89e4-5182-b9d0-cbbfdc2b8514` (`Startup Folder Persistence File Drop`) has **two** distinct persisted runs: Run `d1ef1cdd-2a9f-5419-bd31-3b942cc943b4` (`03:51:23`, `FROZEN_E2_RESEARCH_REPLAY`, `SUCCEEDED`, rule `LR-E2-M3-SYN_07_STARTUP_FOLDER_DROP`) and Run `2ba17182-411b-4fa6-864b-bc0123930691` (`10:15:14`, `LIVE_GENERATION`, `ABSTAINED` via deterministic preflight with `0` LLM dispatches → `NOT_RECORDED` provider). The workspace accurately reflects Run 2's abstention without copying Run 1's frozen rule.
