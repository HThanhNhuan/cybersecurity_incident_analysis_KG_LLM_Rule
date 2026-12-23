# FINAL06A — Implementation Plan (For Researcher Approval Before FINAL06B)

## 1. Backend Scope (`backend/api/routes/research.py`)
- Extend `GET /api/v1/research/e2-summary` (read-only) to return:
  - Corrected `cohort_summary`: `total_cells: 80`, `deterministic_cells: 32`, `llm_cells: 48`.
  - Complete `m3_highlights`: include `structural_coverage: "10/15"` alongside `provisional_core_alignment: "6/15"` and `provisional_full_completeness: "3/15"`.
  - Per-config `e2e_attack_recall` (`TP / 17` POSITIVE_CASE ATTACK rows) alongside conditional metrics (`conditional_precision_pct`, `conditional_recall_pct`, `conditional_f1_pct`, `conditional_fpr_pct`).
  - Optional read-only `case_config_matrix` (16 cases × 5 configs) derived directly from `FINAL01_285_EVENT_LEDGER.csv`, `FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv`, and `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`.
  - Explicit `manuscript_reconciliation_status: "PENDING_UPDATED_MANUSCRIPT"` for E2 (separate from Rev 292).

## 2. Frontend Scope
- `frontend/src/types/cases.ts`: Update `E2ResearchSummaryResponse` for the extended read-only fields.
- `frontend/src/components/research/aw08/tabs/LLMGroundingTab.vue`: Fix line 258 `provider_call_status === 'SUCCESS'` (resolving `0/5` -> `5/5`, `4/5`, `0/5`) and elevate E2 LLM closure accounting above historical Gemini/`APP-4.4C-SUP` sections.
- `frontend/src/views/ResearchExperiment.vue` and `T01`–`T06` tab components (`ExperimentRegistryTab.vue`, `KnowledgeGraphTab.vue`, `BaselinesAblationTab.vue`, `RuleEngineeringTab.vue`, `EvidenceReproducibilityTab.vue`):
  - Reorganize each tab so Primary E2 (`task03j_e2_brgdg_v1`) is the primary content, `BP-EGDG v1.2` is in a dedicated supplementary panel (fixing Defect C), and historical C01/AW-08 sections are clearly labeled and collapsible/secondary (fixing Defect D & E).

## 3. Acceptance Criteria
- `80` total cells (`32` deterministic + `48` LLM) accurately reported; zero `48 cells across 5 configs` conflation.
- Gemini heatmap displays `5/5`, `4/5`, `0/5` responses.
- `BP-EGDG v1.2` E2E Attack Recall (`9/17 = 52.94%`) is no longer under `Cond. FPR`.
- `VERIFIED_AGAINST_MANUSCRIPT (Rev 292)` applies only to historical C01/AW-08 records; E2 shows `PENDING`.
- All existing Vitest, `vue-tsc`, `vite build`, and backend pytest checks pass with zero DB or frozen artifact mutations.
