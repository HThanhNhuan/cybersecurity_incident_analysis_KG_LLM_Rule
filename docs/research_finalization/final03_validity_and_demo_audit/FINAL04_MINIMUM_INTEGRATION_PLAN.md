# FINAL-04 Minimum Integration Plan (Read-Only Readiness Specification)

- **Status:** Planning only (`0` production code changes in this audit).
- **Goal:** Bridge the `RESEARCH_TO_RUNTIME_PARITY` gap identified in [END_TO_END_RUNTIME_PARITY_MATRIX.csv](file:///c:/CT502H/thesis-cti/docs/research_finalization/final03_validity_and_demo_audit/END_TO_END_RUNTIME_PARITY_MATRIX.csv) with minimum changes, preserving existing UI, `FROZEN_DEMO` (`case_01..03`), and `Research & Experiments`.

---

## 1. Minimum Required Implementation Changes

1. **Isolated E2 Research Adapter in `GenerationWorkflowService`:**
   - Add an opt-in strategy (`methodology="task03j_e2_brgdg_v1"`) inside `backend/application/services/generation_workflow_service.py` invoking `GselV2` (`materialize_gsel_v2_candidates`), `extract_behavioral_requirements_v2`, `assess_task03j_e_feasibility`, `verify_task03g_c0`, and `task03j_e2_brgdg_v1` Boolean DNF verification (`P43–P46`), without altering `FROZEN_DEMO` seeded projection.
2. **Authoritative Frozen E2 Case Projection (Additive Seed Option):**
   - Extend `AuthoritativeSeedLoader` (or add an additive E2 projection loader) to project the `4` integrated demo cases (`syn_01_certutil_decode`, `pub_03_otrf_esentutl_sam_copy`, `pub_08_splunk_rundll32_temp_dll`, `syn_08_insufficient_evidence_ctrl`) with shared `ticket_id` + `generation_run_id`, exact `M3` `request_sha256`/`response_content_sha256`, `SigmaRuleRecord`, and `EvaluationRunRecord` / `ReplayRunRecord` traces from `FINAL01_285_EVENT_LEDGER.csv`.
3. **Explicit Abstention & Rejection Semantics:**
   - Map `DETERMINISTIC_PREFLIGHT_ABSTENTION` and E2 behavioral rejection statuses cleanly into `GenerationRunRecord.status` and `GenerationStepRecord` payloads so `AnalysisWorkspaceView.vue` displays abstention/rejection diagnostics without HTTP 500 or broken lineage.
4. **Shared `ResearchIntegrationTrace` & Evidence Lineage Binding:**
   - Populate `ST1Trace`, `ST2Trace`, `RetrievalTrace`, `KnowledgeGraphTrace` (actual 2-hop paths), `FusionTrace`, `LLMDraftTrace`, `ValidationTrace`, and `SigmaTrace` with `M3` artifact hashes while preserving anti-leakage and anti-CoT guards.
5. **Live Inference Authorization & Timeout Handling (Ollama `gpt-oss:20b`):**
   - Add explicit `OLLAMA_LIVE_ENABLED` / `OLLAMA_MODEL` support in `LLMRuntimeFactory` (strictly fail-closed by default) and asynchronous background execution + polling for live calls (`~275 s` mean latency) so FastAPI requests do not time out.

## 2. Minimum Required Regression Tests
- Preserve `test_app2_stability_regression.py` (`case_01..03` `FROZEN_DEMO` hash & idempotency).
- Verify `DETERMINISTIC_PREFLIGHT_ABSTENTION` (`syn_08`) and `task03j_e2_brgdg_v1` `M3` trace projection (`syn_01`, `pub_03`, `pub_08`) across all `5` API/UI phases.
- Verify fail-closed behavior when `RESEARCH_RUNTIME_ENABLED=false` or live LLM flags are disabled.
