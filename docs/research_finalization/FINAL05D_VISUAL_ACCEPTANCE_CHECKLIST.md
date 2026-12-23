# SIGMAGEN — FINAL-05D: Visual Acceptance Checklist

**Status:** Pending Live Browser Visual Inspection (`chrome_devtools` MCP unavailable in this session).  
**Viewports to Inspect:** `1920px`, `1440px`, and narrow responsive width (`< 900px`).

1. **Azure Lavender Light Theme Compliance:**
   - Verify `#F0F3FC` page canvas, `#FFFFFF` cards, `#DCE3F5` borders, `#303F69` headings, and zero dark/black cards or dark code panels across `/generation-runs`, `/generation-runs/:runId`, `/rules`, `/rules/:ruleId`, and `/evaluation`.
2. **Generation Runs (`/generation-runs` & `/generation-runs/:runId`):**
   - Verify 5 KPI cards (`Total Runs: 6`, `Completed: 4`, `Failed: 1`, `Abstained: 1`, `Running: 0`), 3 Analytics cards, full-width Execution Registry with Run ID copy button, and collapsible Auxiliary Tools.
   - Open Run 001 (`ABSTAINED`), Run 002 (`FAILED`), and Run 003 (`COMPLETED`) detail pages and verify light subcards, accurate stage icons, and amber abstention envelope on Run 001.
3. **Detection Rules (`/rules` & `/rules/:ruleId`):**
   - Verify 5 catalog-wide KPI cards (`Validated Rules`, no `Recently Validated`), 40%/60% master-detail split on desktop and stacked layout on narrow screens.
   - Select Run 003 (`LR-TKT-FINAL04C-SMOKE-003`): verify `Ticket Severity: HIGH` and `Sigma Level: informational` are separated; inspect all 4 tabs (`Sigma YAML` + Download, `Validation`, `Provenance`, `Evaluation` + `View Evaluation` link).
4. **Replay & Evaluation (`/evaluation`):**
   - Select Run 003 from the Searchable Rule Selector (`GET /api/v1/rules`) and confirm zero automatic evaluation execution.
   - Verify `app_eval_smoke003_hidden_window_v1@1.0.0`, `TP=2, FP=2, TN=3, FN=0`, `Precision=0.5000`, `Recall=1.0000`, `F1=0.6667`, `FPR=0.4000`, `7/8` coverage, Behavioral Scope Finding banner, and click `Inspect` on `EV-03` and `EV-08` to verify telemetry fields and ground-truth rationale.
5. **Section 8 Fixes:**
   - Verify SigmaGen favicon in browser tab, `Overview` ABSTAINED (amber) / RUNNING (blue) legend & `100.0%` frozen conformance, `Security Tickets` dynamic date range & Y-axis scaling, and `Analysis Workspace` landing page live counts.
