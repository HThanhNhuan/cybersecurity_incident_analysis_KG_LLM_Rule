# AW09-WP01 — Final Audit Summary

**Audit ID:** `SIGMAGEN-AW09-WP01`  
**Status:** **`AW09_WP01_READY_FOR_REVIEW`**  
**Execution Mode:** STRICT READ-ONLY AUDIT (Zero Source/DB/UI/Frozen Artifact Changes)  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** *“Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện”*  
**Date (UTC):** `2026-12-02`

---

## 1. Key Verified Findings

1. **Zero Persisted Runtime External LLM Calls (`0 / 54` in `data/app.db`):**
   - Forensic inspection of run `108a4177-f33c-499b-871e-e77868ecddb8` (`TICKET-LIVE-E2E-002`, `mode="LIVE_GENERATION"`, `DRAFT_GENERATED duration_ms=13`) confirms `provider_class="ControlledDemoLLMProvider"`, `provider_mode="CONTROLLED_TEST_PROVIDER"`, and `model_identifier="controlled-deterministic-v1"`.
   - Across all `54` runs in `data/app.db`, `28` `DRAFT_GENERATED=SUCCESS` steps executed `ControlledDemoLLMProvider`, `3` imported `FROZEN_DEMO`, `13` failed at drafting (`7` `LLM_DRAFT_FAILED`, `6` `LLM_GENERATION_DISABLED`), and `10` skipped prior to drafting (`7` Stage 7 `CONTEXT_BUILT`, `3` Stage 4 `RETRIEVAL_COMPLETED`). External LLM runs existed only in small offline pilot scripts (`gpt-6-luna`: 2 HTTP 200 calls on 1 fixture; `gemini-3.6-flash`: `15` attempts yielding `6` API timeouts/429s and `8/9` Stage 9 validator rejections — **`11.1%`** verified).
2. **KG Prompt Exposure Nullified in Runtime Pipeline:**
   - Across all `46` `KG_ASSISTED` DB runs, **`0 / 46`** propagated any `kg_discovered_evidence_ids` into `FUSION_COMPLETED` or `CONTEXT_BUILT` because `EvidenceFusionService:336-337` initializes discovered items with `(retrieval_score=0.0, graph_relevance_score=0.0)`, `DetectionGenerationContext` omits `graph_context`, and `GenerationWorkflowService:1070-1071` hardcodes `kg_triples_injected_count: 0`.
3. **Generalization Confined by Four Stacked Bottlenecks:**
   - `GroundingContractAdapter:165-177` admits only 2 mutually exclusive schemas (`process_creation` `{Image, CommandLine}` or `network_connection` `{DestinationIp, DestinationPort}`); `ControlledDemoLLMProvider` rejects network schemas and non-`.exe`+flag inputs; `ReplayWorkflowService` targets only local MDE `deviceprocessevents.jsonl` (missing `devicenetworkevents.jsonl`); `EvaluationWorkflowService` fails closed (`GROUND_TRUTH_UNAVAILABLE`) for every custom rule lacking an `authoritative_case_id`.
   - Furthermore, `EXP-PROSP-01/02` executed in `DRY_RUN` (`0` LLM calls) over `EXPLORATORY_AND_NON_HELD_OUT` cases, and `ObservableExtractor` falsely flags `.exe` filenames (`schtasks.exe`) as invalid domains.
4. **Verified Exact Explanations of UI Counts & Legacy Operational Gaps:**
   - **Generation Runs (`54` / `29` Completed / `25` Failed / `53.7%`):** Exact match to `data/app.db` (`29/54 = 53.70%`), conflating `3 FROZEN_DEMO`, `26 CONTROLLED_TEST_PROVIDER`, and `25` failures (including `13` LLM-off/draft blockers and `10` runtime/grounding-blocker tests). `GenerationRunDetailView.vue:726` omits `limit` (`50`), silently hiding `4/54` runs; `.search-input` resolves `--bg-canvas` rainbow gradient.
   - **Detection Rules (`29` total vs `10` Active):** Exact match to `29` `ACTIVE` DB rows (`20` distinct `logical_rule_id`, `9` repeated x2) + `stores/rules.ts:16` (`limit=10`) + `RulesCatalogView.vue:90-96` computing KPIs from page-1 only; dark cyberpunk cards + unreadable dark-on-dark `CodeViewer.vue` contrast (`#475569` on `#0F172A` ≈ `2.3:1`).
   - **Evaluation (`PRQ-API-02`):** `GET /api/v1/evaluation-runs` (and `/replay-runs`) unimplemented; manual UUID input + 4 hardcoded preset pills (including live DB UUID `37ef869b`); custom rules cannot evaluate.
   - **Activity & Webhooks (`PRQ-API-01`, `80` records, `0` attempts, `19` failures):** `GET /api/v1/activity` unimplemented; fallback queries `webhook-deliveries` (`80` `DISABLED` rows, `0` HTTP attempts), and `stores/activity.ts:117` counts `event_type.includes('failed')`, mislabeling `19` `generation.failed` records as `"19 Delivery Failures"`.
   - **System Status & Sidebar:** `AppSidebar.vue:95` displays `"Settings & Setting Status"` linking to read-only `/system`; `/system-status` redirects to `/dashboard`; `/capabilities` reports `live_generation: AVAILABLE` when `ControlledDemoLLMProvider` is active.

---

## 2. Unresolved Evidence Boundaries

- External LLM API request/response payloads and token metrics for historical DB runs (`108a4177`, etc.) are **`NOT_AVAILABLE`** because external LLMs were never invoked in those persisted runs; zero synthetic requests were reconstructed.
- Real-world external LLM generalization across unseen multi-category incidents under paired `FLAT` vs `KG_ASSISTED` treatment remains **empirically unmeasured** until `WP02` + `WP03` execute cleanly.

---

## 3. Deliverable Artifacts Created Under `docs/frontend/aw09_runtime_generalization/wp01/`

1. `AW09_WP01_CURRENT_STATE_AUDIT.md`
2. `AW09_WP01_ACTUAL_LLM_PROVIDER_TRACE.md`
3. `AW09_WP01_PROMPT_AND_TEMPLATE_AUDIT.md`
4. `AW09_WP01_DATASET_GENERALIZATION_AUDIT.md`
5. `AW09_WP01_KG_PROMPT_EXPOSURE_AUDIT.md`
6. `AW09_WP01_RUNTIME_DATA_LIFECYCLE_MATRIX.md`
7. `AW09_WP01_BACKEND_API_CONTRACT_GAP_REPORT.md`
8. `AW09_WP01_OPERATIONAL_UIUX_GAP_REPORT.md`
9. `AW09_WP01_PRIORITIZED_GAP_REGISTER.md`
10. `AW09_WP01_PROPOSED_IMPLEMENTATION_ROADMAP.md`
11. `AW09_WP01_FINAL_AUDIT_SUMMARY.md`
12. `wp01_db_evidence_summary.json` & `wp01_gap_register.json`
13. `wp01_before_fingerprints.json` & `wp01_after_fingerprints.json`
14. `AW09_WP01_AUDIT_REVIEW.zip`

---

## 4. Protected-File Integrity Verification

All `949` protected repository paths (backend Python, frontend source, `frontend/package.json`, SQLite databases, `outputs/**`, `docs/research/app44d/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, `tr03a/**`, `prospective_preflight/**`, `app44c_sup_v3_freeze_package/**`, `ThesisTemplate (2).docx`) were fingerprinted (SHA-256 + byte size) before and after the audit via `wp01_before_fingerprints.json` and `wp01_after_fingerprints.json`: **`949 / 949` exact matches (`0` drift, `0` missing, `0` added)**.

**Awaiting explicit reviewer approval before initiating `WP02` implementation.**
