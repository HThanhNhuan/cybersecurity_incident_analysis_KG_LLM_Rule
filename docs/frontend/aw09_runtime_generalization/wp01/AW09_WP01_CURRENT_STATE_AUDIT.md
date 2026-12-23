# AW09-WP01 — Current State Audit

**Audit ID:** `SIGMAGEN-AW09-WP01`  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** *“Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”*  
**Date (UTC):** `2026-12-02`  
**Authoritative Database Audited:** `data/app.db` (`1,445,888` bytes; SHA-256 `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`, opened read-only `?mode=ro`)

---

## 1. Executive Summary

AW-08 C03 and TR-03A established evidence reconciliation and Research Dashboard alignment within a narrow frozen demonstrator boundary. This read-only WP01 audit reveals that across the broader runtime system:

1. **Zero persisted runtime runs in `data/app.db` used an external LLM (`0 / 54`).** All `28` runs reaching `DRAFT_GENERATED = SUCCESS` (including `26` `LIVE_GENERATION::COMPLETED` and `2` `SPEC_VERIFIED`-failed runs) executed `ControlledDemoLLMProvider` (`provider_mode="CONTROLLED_TEST_PROVIDER"`, `model_identifier="controlled-deterministic-v1"`). The label `mode="LIVE_GENERATION"` denotes non-frozen pipeline execution rather than external API invocation.
2. **External live LLM calls occurred only in offline research/pilot scripts with high failure/rejection rates.** Specifically, `outputs/live_llm_pilot/llm12b_live_pilot_report.md` records `3` attempts (`2` succeeding HTTP calls with `gpt-6-luna`), and `outputs/llm_stability_gemini_final/llm_stability_summary.json` records `15` attempts on `gemini-3.6-flash` (`6` HTTP/timeout/429 failures, `9` schema-valid responses, `8/9` failing `DetectionSpecValidator` primarily on `LOG_SOURCE_GROUNDING`, `1/9 = 11.1%` verified).
3. **Runtime generalization is constrained by four stacked hardcodings:** `GroundingContractAdapter` accepts only two mutually exclusive telemetry schemas (`process_creation` `{Image, CommandLine}` or `network_connection` `{DestinationIp, DestinationPort}`); `ControlledDemoLLMProvider` accepts only `process_creation` regex matches on `.exe` + flag tokens; `ReplayWorkflowService` replays only against local MDE `deviceprocessevents.jsonl` (missing `devicenetworkevents.jsonl`) using fixed field mappings; and `EvaluationWorkflowService` fails closed (`GROUND_TRUTH_UNAVAILABLE`) for every custom rule lacking an `authoritative_case_id`.
4. **KG-assisted prompt exposure did not reach the LLM in runtime runs.** Across all `46` `KG_ASSISTED` runs in `data/app.db`, `0 / 46` included any `kg_discovered_evidence_ids` in `FUSION_COMPLETED` or `CONTEXT_BUILT`, because `EvidenceFusionService` initializes `discovered_evidence_ids` with `retrieval_score=0.0, graph_relevance_score=0.0` (eliminating `0.65` of fusion score weight) and `DetectionContextAssembler` has no `graph_context` serialization field.
5. **Operational UI surfaces retain legacy dark cyberpunk styles, pagination-dependent KPIs, and unresolved `PRQ-API-01` / `PRQ-API-02` blockers.** Key examples include unreadable dark-on-dark `CodeViewer.vue` contrast (`#475569` on `#0F172A`), page-1 KPI counts (`10` Active Rules shown on `/rules` out of `29` DB rows), `deliveryFailureCount` on `/activity` reporting `19` failures when `0` HTTP webhook attempts exist, and legacy dark cards in `/rules`, `/rules/:ruleId`, `/generation-runs/:runId`, `/evaluation`, and `/webhooks`.

---

## 2. Database & Artifact State Inventory (`data/app.db`)

Measured via read-only SQLite connection (`wp01_db_evidence_summary.json`):

| Entity / Table | Row Count | Key Breakdown |
|---|---:|---|
| `security_tickets` | `40` | Status: `INGESTED=32`, `ENRICHED=4`, `COMPLETED=2`, `GENERATING=1`, `QUEUED=1`; `5` mock/seed `TKT-8837..8841` have `0` generation runs |
| `generation_runs` | `54` | `FROZEN_DEMO::COMPLETED=3`, `LIVE_GENERATION::COMPLETED=26`, `LIVE_GENERATION::FAILED=25` (`KG_ASSISTED`: `25` completed / `21` failed; `FLAT_RETRIEVAL_NO_KG`: `1` completed / `4` failed) |
| `generation_steps` | `648` | Exactly `12` steps per run (`54 * 12 = 648`) |
| `evidence_snapshots` | `52` | Snapshot missing only on runs failing before snapshot stage (or 2 early blockers) |
| `detection_specifications` | `29` | Exact `1:1` match with the `29` completed runs (`26` `LIVE_GENERATION::COMPLETED` + `3` `FROZEN_DEMO::COMPLETED`); `0` persisted for failed Stage 9 runs |
| `draft_revision_attempts` | `0` | Zero persisted revision attempts (`max_repair_attempts=0`, `revision_policy=None` in live DI) |
| `sigma_rules` | `29` | All `29` have `status='ACTIVE'`; `3` have `authoritative_case_id` set; `20` distinct `logical_rule_id` (`9` IDs duplicated x2) |
| `validation_runs` | `29` | `1` per persisted rule |
| `translation_runs` | `29` | `1` per persisted rule (`splunk`) |
| `replay_runs` | `17` | Replayed against `deviceprocessevents.jsonl` (or `TELEMETRY_MISSING`) |
| `evaluation_runs` | `10` | Only rules linked to authoritative cases produce non-null confusion matrices; custom rules return `GROUND_TRUTH_UNAVAILABLE` |
| `webhook_deliveries` | `80` | All `80` have `attempt_count=0`, `delivery_status='DISABLED'`, `last_error='Webhooks are disabled in configuration.'` (`19` are `generation.failed` envelopes) |

Database sibling check: `data/demo_isolated.db`, `data/staging/prospective_staging_exp-prosp-01.db`, and `data/staging/prospective_staging_exp-prosp-02.db` share identical SHA-256 (`a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`) and identical row counts to `data/app.db`; `data/runtime/app_working.db` holds `44` tickets and the same `54` runs / `29` rules / `80` webhooks; `data/sigmagen.db` and `backend/app.db` are `0`-table empty SQLite files.

---

## 3. Startup Configuration & Default Provider Posture

| Locator | Setting / Code | Observed Effect |
|---|---|---|
| `scripts/start_backend_research.ps1:1-5` | `RESEARCH_RUNTIME_ENABLED="true"`, `OPENAI_LIVE_ENABLED="false"`, `CONTROLLED_LLM_ENABLED="true"` | Local research/UI server explicitly disables OpenAI live calls and activates `ControlledDemoLLMProvider`. |
| `backend/application/integration/llm_runtime_factory.py:48-155` | `LLMRuntimeFactory.get_llm_provider()` | Checks `test_provider_override` -> `gemini` (`LLM_PROVIDER=gemini` or `GEMINI_API_KEY` + `GEMINI_LIVE_ENABLED=true`) -> `openai` (`LLM_PROVIDER=openai` or `OPENAI_LIVE_ENABLED=true`) -> `ControlledDemoLLMProvider` (`CONTROLLED_LLM_ENABLED=true`) -> `None` (`DISABLED`). |
| `backend/api/dependencies.py:119-134` | `get_generation_workflow()` | If `ResearchRuntimeFactory.is_enabled()` is false, instantiates `GenerationWorkflowService(session=db)` with `retriever=None`, failing live runs at Stage 4 with `APPLICATION_INTEGRATION_BLOCKER`. |
| `backend/application/services/generation_workflow_service.py:1145-1146` | `DetectionSpecificationService(provider=self.llm_provider).generate_specification(...)` | Calls with default `max_repair_attempts=0`; `revision_policy` defaults to `None` in DI (`dependencies.py`). |

---

## 4. Separation of Capabilities: Implemented vs. Demonstrated

| Capability | Implemented in Code | Empirically Demonstrated (Evidence) |
|---|---|---|
| External OpenAI Responses API structured drafting | Yes (`backend/detection_spec/openai_provider.py`) | Limited: `3` attempts (`2` HTTP 200) on controlled smoke fixture (`gpt-6-luna`, `outputs/live_llm_pilot/llm12b_live_pilot_report.md`). `0` DB runtime runs. |
| External Gemini structured JSON drafting | Yes (`backend/detection_spec/gemini_provider.py`) | Partial/Unstable: `15` attempts on `3` tickets (`gemini-3.6-flash`, `llm_stability_summary.json`): `6` HTTP timeout/429 failures, `8` validator rejections (`LOG_SOURCE_GROUNDING`), `1` verified (`11.1%`). `0` DB runtime runs. |
| Controlled deterministic regex drafting | Yes (`ControlledDemoLLMProvider`) | Yes: `28` `DRAFT_GENERATED` DB steps (`26` completed runs + `2` failed Stage 9). Strictly limited to `process_creation` `{Image, CommandLine}` with `.exe` + flag tokens. |
| Hybrid retrieval (Exact + BM25 + Dense + RRF) | Yes (`HybridRetrievalService`) | Yes on offline 10-query pilot (`outputs/retrieval_v1_1/`) and runtime DB runs (`7452d721...` etc.). |
| KG-assisted prompt context injection | Incomplete: traversal runs (`GraphExpansionService`), fusion drops KG items, context schema omits `graph_context` | Not demonstrated (`0 / 46` DB runs exposed KG-discovered items; `6 / 7` preflight cases had identical prompt evidence). |
| Custom-rule telemetry replay & scientific evaluation | Replay: limited to `deviceprocessevents.jsonl`; Evaluation: blocked (`GROUND_TRUTH_UNAVAILABLE`) without `authoritative_case_id` | Replay demonstrated on Case 01, Case 02, and MDE process-creation live rules; Case 03 blocked (`TELEMETRY_MISSING`); Case 04 controlled evaluation (`25%` recall). |
| Operational UI parity with V05 Light Glassmorphism | Dashboard (`DashboardView.vue`), Tickets (`TicketsView.vue`), Workspace (`AnalysisWorkspaceView.vue`), Research (`ResearchExperiment.vue`) | Operational sub-views (`/rules`, `/rules/:ruleId`, `/generation-runs/:runId`, `/evaluation`, `/activity`, `/webhooks`, `CodeViewer.vue`) retain dark panels, readability contrast defects, and `PRQ-API-01/02` blockers. |
