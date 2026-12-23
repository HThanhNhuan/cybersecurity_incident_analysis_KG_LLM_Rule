# FINAL06B Frontend Data Binding Report

## Modified Frontend Files

1. `frontend/src/types/cases.ts`: Replaced coarse `E2ResearchSummaryResponse` types with full typed interfaces (`E2ResearchIdentity`, `E2CaseConfigCell`, `E2SemanticConfigSummary`, `E2ProvenanceConfigSummary`, `E2PairedComparisonSummary`, `E2BenignRobustnessConfigRow`, `E2MetricProvenanceItem`) and added `e2e_attack_recall_pct` / `e2e_attack_recall_fraction` on `E2ConfigComparativeRow`.
2. `frontend/src/stores/research.ts`: Added `e2Summary`, `e2SummaryLoading`, `e2SummaryError`, `e2SummaryRequestSeq`, and `loadE2Summary()` with monotonic sequence-based race protection.
3. `frontend/src/components/research/aw08/tabs/LLMGroundingTab.vue`: Fixed Gemini repeatability heatmap filter (`provider_call_status === 'SUCCESS'`) so `TICKET-LLM-001` displays `5/5 responses`, `TICKET-LIVE-E2-002` displays `4/5 responses`, and `TICKET-LIVE-E2-003` displays `0/5 responses`.
4. `frontend/src/views/ResearchExperiment.vue`:
   - Displays `PENDING_UPDATED_MANUSCRIPT` for E2 manuscript reconciliation status.
   - Displays `80 total cells (32 deterministic + 48 LLM across 5 configs)` in the T01 banner.
   - Separates `Cond. FPR` and `E2E Attack Recall` into distinct columns in the T04 comparative table so `BP-EGDG v1.2` renders `0%` in `Cond. FPR` and `9/17 (52.94%)` in `E2E Attack Recall`.
   - Uses `useResearchStore()` when Pinia is active while preserving standalone mount compatibility.
