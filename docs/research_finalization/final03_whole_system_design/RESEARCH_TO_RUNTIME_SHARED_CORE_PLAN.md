# Research-to-Runtime Shared Core Architecture Plan (`FINAL-04` Blueprint)

- **Status:** Architecture specification only (`0` implementation changes made).
- **Principle:** Reuse one shared methodology core (`task03j_e2_brgdg_v1`) behind `GenerationWorkflowService` while preserving the existing 5-phase Vue UI ([AnalysisWorkspaceView.vue](file:///c:/CT502H/thesis-cti/frontend/src/views/AnalysisWorkspaceView.vue)) and legacy seeded `case_01..03`.

---

## 1. Minimum Shared-Core Architecture

1. **Authoritative Identities:**
   - **ST Identity:** `SecurityTicketRecord.id` (UUID) + immutable `case_id` + `ticket_sha256`.
   - **Generation Run Identity:** `GenerationRunRecord.id` (UUID) + `methodology_version` (`"task03j_e2_brgdg_v1"` vs `"legacy_f38dd00"` vs `"runtime_live"`).
2. **Versioned Methodology Adapter (`backend/application/integration/e2_methodology_adapter.py`):**
   - Wraps `GselV2` (`materialize_gsel_v2_candidates`), `extract_behavioral_requirements_v2`, `assess_task03j_e_feasibility`, `verify_task03g_c0`, `task03j_e2_brgdg_v1` Boolean DNF verifier, and `DeterministicSigmaCompiler` + `PySigmaAdapter`.
   - Emits standard `GenerationStepRecord` entries (`ST-1`..`ST-12`) consumed by `ResearchTraceBuilder` (`ResearchIntegrationTrace`) with zero schema breakage for Phases 1–4.
3. **Two Clean Execution Modes (Preserving Legacy `case_01..03`):**
   - **`FROZEN_DEMO` (Legacy `case_01..03` + Additive Frozen `E2 M3` Projection):** Projects `syn_01_certutil_decode`, `pub_03_otrf_esentutl_sam_copy`, `pub_08_splunk_rundll32_temp_dll`, and `syn_08_insufficient_evidence_ctrl` from `e944ef14ed95` with exact `request_sha256`, `response_content_sha256`, `SigmaRuleRecord`, and `EvaluationRunRecord` / `ReplayRunRecord` (`FINAL01_285_EVENT_LEDGER.csv`), clearly labeled `FROZEN_RESEARCH_REPLAY`.
   - **`LIVE_GENERATION` (Explicitly Authorized):** Routes through the same `E2` shared core adapter using `LLMRuntimeFactory` (adding fail-closed `OLLAMA_LIVE_ENABLED` + background task polling for `~275 s` latency).
4. **Abstention & Rejection Display:**
   - Map `DETERMINISTIC_PREFLIGHT_ABSTENTION` (`syn_08`) and `BEHAVIORAL_VERIFICATION_REJECTED` to explicit `GenerationRunRecord.status` values (`ABSTAINED`, `VERIFICATION_REJECTED`) so `Phase3Proposal.vue` / `Phase4Verification.vue` render the exact abstention/rejection reason without fabricating a Sigma rule.
5. **Phase 5 & Workspace Separation:**
   - `Phase5Evaluation.vue` displays single-rule `ReplayRunResponse` & `EvaluationRunResponse` for the active `SigmaRuleRecord.id`, while `ResearchExperiment.vue` remains strictly separate for 5-configuration comparative metrics.
