# FINAL06D Scientific Acceptance Checklist

| Item | Requirement | Status | Verification Evidence |
| --- | --- | --- | --- |
| D1 | Shared header shows E2 identity & API-backed counts | VERIFIED | `ResearchHeader.vue` + `final06cResearchExperiment.spec.ts` |
| D2 | Provenance legend, TP/FP direction, common vs cohort distinction, accurate config definitions | VERIFIED | `E2KnowledgeGraphTab.vue`, `E2BaselinesAblationTab.vue`, `final06cResearchExperiment.spec.ts` |
| D3 | `PUB_01` `behavioral_status` binding, request-seq guard, missing vs zero | VERIFIED | `E2LlmGroundingTab.vue` (`BEHAVIORAL_COVERAGE_VERIFIED_COMPLETE`) + `final06cResearchExperiment.spec.ts` |
| D4 | Cross-config 57-event identity validation & explicit F1 denominator formula | VERIFIED | `e2_research_service.py` + `test_matrix_validation_rejects_mismatched_event_identities_across_configs` |
| D5 | `3/13, 10/13, 3/13, 8/13, 2/13` semantic review + `TP/FN`, `FP/TN` confusion matrix | VERIFIED | `E2RuleEvaluationTab.vue` + `final06cResearchExperiment.spec.ts` |
| D6 | Interactive browser verification across all 6 tabs at responsive widths | PENDING_RESEARCHER_BROWSER_CHECK | Automated Vitest, `vue-tsc`, and `vite build` passed; live browser interaction check after FastAPI restart pending researcher verification |
