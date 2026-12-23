# SIGMAGEN — FINAL-05A: Full Application Integration & Data Continuity Audit

**Status:** `FINAL05A_APPLICATION_AUDIT_COMPLETED`  
**Audit Mode:** Strictly Read-Only (0 LLM inferences, 0 generation runs, 0 evaluations, 0 DB/code/frozen-artifact modifications)  
**Runtime Database:** `data/app_ollama_smoke.db`  
**Authoritative Research Decision Preserved:** `RETAIN_E2_WITH_EXPLICIT_LIMITS`

---

## 1. Executive Summary
Across the backend and database layers, end-to-end lineage and isolation for **Run 001** (preflight abstention), **Run 002** (live Ollama + behavioral rejection), and **Run 003** (live Ollama → verified Sigma rule → approved evaluation) are **intact and strictly isolated**:
- Run 001 (`073637e9-2101-4f85-9e0c-ca8957be994c`, `ABSTAINED`) and Run 002 (`79dea520-7115-4e02-bf46-dd8107e354ed`, `FAILED`) have `rule_id = None` and `evaluation_status = "NOT_EVALUATED — BLOCKED_BY_UPSTREAM_FAILURE"`, and never expose downstream rules or evaluation metrics.
- Run 003 (`4b388066-3ed8-4ed0-8f16-5f69cc3bb568`, `COMPLETED` / `RULE_READY`) links cleanly to ticket `TKT-FINAL04C-SMOKE-003`, rule `dba23720-bc8b-4679-bfb4-e5905f314087` (`LR-TKT-FINAL04C-SMOKE-003` v1, Sigma UUID `1df7adf8-87f0-54c9-80e0-b89a00013cb6`), validation `981c3d57-816d-4316-a42b-233dbe95000c`, and evaluation `b16c392e-b54a-4709-ba1e-cdbce02d89d9` (`app_eval_smoke003_hidden_window_v1@1.0.0`).
- **0 P0 issues** (no cross-run contamination, no fabricated metrics, no unsafe execution).
- **9 P1 issues** and **7 P2/P3 clusters** were identified across the frontend/API boundary — primarily around UI dataset selection (`dataset_id`), `dataset_name` exposure, false `DEVELOPMENT CASE EXPOSURE` banner on `SYNTHETIC_APPLICATION_APPROVED`, Phase 2 not calling `derivePhase2OriginCounts`, hardcoded dashboard/webhooks/system static badges, and the existing `APP-4.4D` `prebuild` hash mismatch.

Companion matrices:
- `docs/research_finalization/FINAL05A_MODULE_MATRIX.csv`
- `docs/research_finalization/FINAL05A_DATA_LINEAGE_MATRIX.csv`
- `docs/research_finalization/FINAL05A_ISSUE_REGISTER.csv`

---

## 2. Database, Artifact Integrity & Runtime Verification (Read-Only)
1. **Smoke DB (`data/app_ollama_smoke.db`) Counts:**
   - `security_tickets`: `6` (3 legacy seeded + `TKT-FINAL04C-SMOKE-001/002/003`)
   - `generation_runs`: `6` (3 `FROZEN_DEMO`, 3 `LIVE_GENERATION` E2 runs)
   - `sigma_rules`: `4` (3 legacy + `dba23720-bc8b-4679-bfb4-e5905f314087` with `authoritative_case_id = NULL`)
   - `validation_runs`: `4` (all `CONFORMANCE_VERIFIED`, `pysigma_valid=1`, `schema_valid=1`)
   - `evaluation_runs`: `4` (3 legacy `PARTIALLY_EVALUATED` + `b16c392e-b54a-4709-ba1e-cdbce02d89d9` `EVALUATED`)
2. **Hash & Metric Reconciliation:**
   - `telemetry.jsonl` SHA-256: `0cb1d6793ea9b24f0359bcc6f613c6adbdafdea1d1dd471b23048118d96ea71c` (matches `manifest.json`)
   - `ground_truth.json` SHA-256: `13f37c2bc5e6233823c89a00b81c9a4993920149c88f633080f294fff9813335` (matches `manifest.json`)
   - Run 003 Sigma YAML SHA-256: `9da71c40e5b997af8e5751e0969826b9e51c0efbc57c94e5b9041c9d9ca0d944` (matches `sigma_rules.artifact_sha256`)
   - Event-level reconciliation (`outputs/application_evaluations/b16c392e-b54a-4709-ba1e-cdbce02d89d9/evaluation_result.json` vs `evaluation_runs`): `TP=2, FP=2, TN=3, FN=0, EXCLUDED=1 (EV-08 UNKNOWN/INDETERMINATE)`, `Precision=0.5`, `Recall=1.0`, `F1=0.666667`, `FPR=0.4`, determinate coverage `7/8`.
3. **Official Build Integrity Gate (`frontend/npm run prebuild`):**
   - Fails with exit code `1` at `backend/rule_execution/app44d_mde_mapping.py` (Expected `fcbff1006dc6b798288c1b39aa927701368185caaed2c29619ea78cc322a1b23`, Found `b19948273b4b84a56513b7ac3256c33b278df5fdb5788b1b18a4fdd08fa481ed`). Preserved untouched per audit constraints.
4. **Verification Scope Note:**
   - All 11 modules were audited at **source-level** and **read-only API/DB-level** (`http://127.0.0.1:8000` + `data/app_ollama_smoke.db`). **Live browser visual acceptance** remains pending because `chrome_devtools` MCP remote debugging was unavailable in this session.

---

## 3. Key Findings by Priority

### P1 — Materially Misleading UI or Broken Core Workflow
- **ISS-001 (Evaluation & Phase 5):** `EvaluationRunResponse` omits top-level `dataset_name` and `TabEvaluationScorecard.vue` / `EvaluationView.vue` do not fall back to `evidence_card_json.dataset_name`, rendering `app_eval_smoke003_hidden_window_v1@1.0.0` as `Controlled Benchmark` / `DATASET_NOT_RECORDED`.
- **ISS-002 (Evaluation UI Selection):** `EvaluationView.vue` (`#case-hint-input`) and `evaluationWorkbench.ts` only send `case_id` or empty body; users cannot select `dataset_id` / `dataset_version` from the UI even though `EvaluationCreateRequest` supports them.
- **ISS-003 (Evaluation Banner):** `EvaluationView.vue:203` checks `benchmarkType.includes('synthetic')`, falsely triggering the legacy `DEVELOPMENT CASE EXPOSURE (CASES 01–03)` warning on `SYNTHETIC_APPLICATION_APPROVED`.
- **ISS-004 (Phase 2 KG Attribution):** `Phase2Intelligence.vue` never calls `derivePhase2OriginCounts(e2Investigation)` from `e2Presentation.ts:23-44`, so `evidence_origin_disposition.graph_evidence_in_prompt_count` is not rendered in Phase 2.
- **ISS-005 (Overview Hardcoding):** `DashboardView.vue` hardcodes `100% Conformance Verified` on the live Sigma Rules card (`L847-851, 1193`), falls back to `case_01..03` (`L878`), and hardcodes `'Separate from 54 operational runs'` (`L1208`), while `dashboard_query_service.py:36-53` returns hardcoded `controlled_benchmark` / `sigma_conformance` dicts.
- **ISS-006 (Activity Feed Truncation):** `stores/activity.ts:128-131` hardcodes `limit=100, offset=0` with no pagination or truncation warning.
- **ISS-007 (Webhooks Static Readiness):** `WebhooksView.vue:674,696,700,708,737` hardcodes static environment claims instead of reading `systemStore.capabilities`.
- **ISS-008 (System Status Drawer):** `SystemStatusView.vue:554-560` hardcodes `Active Mode: Controlled Demonstrator (APP-5.4)` and `CONTROLLED_LLM_ENABLED=true`.
- **ISS-009 (APP-4.4D Prebuild Gate):** `npm run prebuild` fails on `app44d_mde_mapping.py` hash mismatch.

### P2 & P3 — Secondary Functionality & Usability Issues
- **ISS-010 (P2, Phase 3):** Selection/ATT&CK/Filter card click handlers in `Phase3Proposal.vue` use `selection_id` instead of array index `idx`, breaking inspector selection.
- **ISS-011 (P2, Tickets):** Synchronous generation failure hides the `Rule Generation Failed` card unless the `runs` tab is active.
- **ISS-012 (P2, Generation Runs):** `ABSTAINED` runs are missing from `statusFilter`, badged `'active'` / `'Run in progress'`, show `'Stg 12'` and red `EXECUTION_FAILURE` banners, and Stage Durations shows green checkmarks for failed/skipped stages.
- **ISS-013..016 (P2/P3):** Page-scoped KPI cards in `RulesCatalogView`, omitted `loadHealth()` and `ticketSeverityCounts` in `DashboardView`, `deliveryFailureCount` & `WEBHOOKS ACTIVE` in `ActivityFeedView`, unattempted signature text in `WebhooksView`, inline gate duplication in `EvaluationView`, and minor naming/query-param polish items.

---

## 4. Research & Application Isolation Verdict
- `/research` (`ResearchExperiment.vue`) and `/api/v1/research/e2-summary` read exclusively from SHA-256-verified frozen E2 artifacts (`RETAIN_E2_WITH_EXPLICIT_LIMITS`) and never query operational SQLite tables.
- `/cases` (`AuthoritativeCasesView.vue`) cleanly separates the 16-case frozen E2 M3 cohort and 3 legacy cases from newly ingested tickets and Run 003's evaluation.
- Run 001 and Run 002 are strictly isolated from Run 003's rule and evaluation records.
