# SIGMAGEN — FINAL-05C: Manual Browser Acceptance Checklist

**Status:** Pending Visual & Interactive Verification (`chrome_devtools` MCP was unavailable during automated acceptance).  
**Frontend URL:** `http://127.0.0.1:5173` | **Backend URL:** `http://127.0.0.1:8000`  
**Constraint:** Do NOT click `Run Evaluation`, `Run Replay`, or `Generate Detection Rule` during acceptance inspection.

---

1. **Overview (`/dashboard`):**
   - Confirm `Tickets: 6`, `Generation Runs: 6`, `Sigma Rules: 4` with `100% Conformance Verified` (`4/4` operational validation), and `Benchmark Cases: 3`.
   - Confirm Donut Legend shows `Completed: 4`, `Failed: 1`, `Abstained / Running: 1`, and ticket severities (`High: 5`, `Medium: 1`).
2. **Security Tickets (`/tickets`):**
   - Inspect `TKT-FINAL04C-SMOKE-001`, `002`, and `003`; verify `Observable validity score` and `Content signal score` subtitles do not say `Not recorded in payload` when scores exist.
3. **Generation Runs (`/generation-runs` & `/generation-runs/:runId`):**
   - Filter by `Abstained` (`073637e9...`): verify warning badge (`ABSTAINED`), progression `Stg 08 ABSTAINED`, and amber `DETERMINISTIC ABSTENTION` envelope (no red `EXECUTION_FAILURE` or green checkmarks on skipped stages).
   - Inspect Run 002 (`79dea520...`): verify `FAILED` at `SPEC_VERIFIED` (`BEHAVIORAL_VERIFICATION_REJECTED`) and red error icon on failed stage.
4. **Analysis Workspace — Run 003 (`/workspace?runId=4b388066-3ed8-4ed0-8f16-5f69cc3bb568`):**
   - **Phase 2:** Verify Architecture Guard banner displays `E2 Evidence Origin` counts and `Model-Request Graph Inclusion: 0 graph evidence entries in effective model request`; click `View` on a retrieval row to verify `canonical_text` and `retrieval_origin`.
   - **Phase 3:** Click each Selection Condition card in `Structured` tab and verify the inspector switches to that exact component.
   - **Phase 4:** Verify `Suspicious PowerShell Hidden Window Execution` YAML (`1df7adf8-87f0-54c9-80e0-b89a00013cb6`) and `CONFORMANCE_VERIFIED`.
   - **Phase 5:** Verify `EVALUATION_COMPLETED`, dataset `app_eval_smoke003_hidden_window_v1@1.0.0`, `TP=2, FP=2, TN=3, FN=0`, `Precision=50.0%`, `Recall=100.0%`, `F1=66.7%`, `FPR=40.0%`. Reload the page and confirm zero new POST requests occur.
5. **Analysis Workspace — Run 001 & Run 002:**
   - Open `073637e9...` and `79dea520...`; verify Phase 2 shows `MODEL_REQUEST_NOT_CONSTRUCTED` for Run 001, and Phases 4–5 show no rule and `NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE`.
6. **Detection Rules (`/rules` & `/rules/dba23720-bc8b-4679-bfb4-e5905f314087`):**
   - Verify `Draft` appears in Status filter, KPI cards show `Active: 4, Draft: 0, Invalid: 0`, and `Related Ticket` links to `/tickets?ticketId=TKT-FINAL04C-SMOKE-003`.
7. **Evaluation Workbench (`/evaluation?ruleId=dba23720-bc8b-4679-bfb4-e5905f314087&tab=evaluation`):**
   - Verify `Approved Application Dataset` dropdown lists `app_eval_smoke003_hidden_window_v1@1.0.0 (windows/process_creation)` without auto-executing.
   - Verify `app_eval_smoke003_hidden_window_v1@1.0.0` metrics render cleanly **without** the `DEVELOPMENT CASE EXPOSURE (CASES 01–03)` banner.
8. **Benchmark Library (`/cases`) & Research Experiment (`/research`):**
   - Verify 16 frozen E2 cases and `RETAIN_E2_WITH_EXPLICIT_LIMITS` remain completely isolated from Run 003's synthetic evaluation.
9. **Activity (`/activity`), Webhooks (`/webhooks`), System Status (`/system`):**
   - Verify `/activity` shows `SOURCE AUDIT: WEBHOOK DELIVERIES`, `/webhooks` Section 6 reflects live `capabilities`, and `/system` drawer shows live `execution_policy` / `readiness_state` and `app_checkpoint: ab0e297`.
