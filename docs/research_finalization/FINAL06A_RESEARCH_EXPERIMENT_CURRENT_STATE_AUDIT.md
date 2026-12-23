# FINAL06A — Research Experiment Current State Audit

> **Audit Scope:** READ-ONLY audit of `/research` (`frontend/src/views/ResearchExperiment.vue`, `frontend/src/components/research/aw08/*`, `frontend/src/composables/useAw08Research.ts`, `frontend/src/data/aw08ResearchEvidence.generated.ts`, and `backend/api/routes/research.py`). Zero source, database, or frozen artifact modifications were performed.

## 1. Confirmed Defects

### A. Experimental Cell Accounting (`ResearchExperiment.vue` & `backend/api/routes/research.py`)
- **Observed Defect:** T01 banner displays *"3 deterministic preflight abstentions across 48 cells (5 configs)"*.
- **Root Cause:** `backend/api/routes/research.py:103` sets `cohort_summary.total_cells = len(cells)` where `cells` in `TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json` contains **48 LLM cells** (`16 × 3` for `M2_A`, `M2_B`, `M3`), while `configs_count = 5` includes the 2 deterministic baseline configs (`D-A`, `D-G`, `16 × 2 = 32` cells).
- **Reconciliation:** Total experimental cells = **80** (`5 configs × 16 cases`): **32 deterministic cells** (`D-A`, `D-G`) + **48 LLM cells** (`M2_A`, `M2_B`, `M3`). Among the 48 LLM cells: **39 response-backed** (`37 NEW_LIVE_REQUEST` + `2 REUSED_IDENTICAL_BATCH_RESPONSE` = **37 unique persisted responses**) and **9 deterministic preflight abstentions** (`3` in `M3`).

### B. Historical Gemini Repeatability Heatmap (`LLMGroundingTab.vue`)
- **Observed Defect:** Heatmap displays `0/5 responses` for all 3 tickets (`TICKET-LLM-001`, `TICKET-LIVE-E2-002`, `TICKET-LIVE-E2-003`) despite the header/dropdown reporting `9/15` provider responses.
- **Root Cause:** `frontend/src/components/research/aw08/tabs/LLMGroundingTab.vue:258` filters `provider_call_status === 'SUCCEEDED'`, whereas `aw08ResearchEvidence.generated.ts` and `outputs/llm_stability_gemini_final/llm_stability_trials.csv` record `'SUCCESS'`.
- **Source-Verified Counts:** `TICKET-LLM-001`: **5/5** `SUCCESS` (`0/5` `VERIFIED`); `TICKET-LIVE-E2-002`: **4/5** `SUCCESS` (`1/5` `VERIFIED` conditional); `TICKET-LIVE-E2-003`: **0/5** `SUCCESS` (`5/5` `FAILED`).

### C. BP-EGDG Metric Misplacement (`ResearchExperiment.vue`)
- **Observed Defect:** `ResearchExperiment.vue:126` renders `<td>E2E: 9/17 (52.94%)</td>` directly under the `<th>Cond. FPR</th>` column in the T04 summary table.
- **Required Fix:** Move supplementary `BP-EGDG v1.2` (`TASK05B_MIXED_RESULTS`, `8/15` positive compiled, `5 C0_V41_REJECTED + 2 BEHAVIORAL_VERIFICATION_REJECTED`, Conditional F1 `90.0%`, E2E Attack Recall `9/17 (52.94%)`) into a dedicated supplementary section with separate Conditional vs End-to-End columns.

### D. Historical C01/AW-08 Prioritized Over Retained E2 Methodology
- **Observed Defect:** `ResearchExperiment.vue` delegates 95% of all six tabs (`ExperimentRegistryTab`, `KnowledgeGraphTab`, `LLMGroundingTab`, `BaselinesAblationTab`, `RuleEngineeringTab`, `EvidenceReproducibilityTab`) to historical `aw08ResearchEvidence.generated.ts` (`C01`/`AW-08` component & controlled-provider experiments), relegating `task03j_e2_brgdg_v1` to a top summary box.
- **Required Separation:** Prioritize **1. Primary Retained E2 (`task03j_e2_brgdg_v1`)**, explicitly scope **2. Supplementary `BP-EGDG v1.2`**, and group **3. Historical C01/AW-08 component experiments**, **4. Historical controlled-provider (`APP-4.4C-SUP V1–V3`)**, and **5. Historical Gemini pilot (`gemini-3.6-flash`)** as secondary expandable/supporting evidence.

### E. Manuscript Verification Labels (`VERIFIED_AGAINST_MANUSCRIPT`)
- **Audit Finding:** All `VERIFIED_AGAINST_MANUSCRIPT` badges in `aw08ResearchEvidence.generated.ts`, `ExperimentRegistryTab.vue`, and `BaselinesAblationTab.vue` explicitly reference historical **`ThesisTemplate (2).docx (Rev 292)`** (`scratch/thesis_reference/ThesisTemplate (2).docx`, `9,803,120` bytes).
- **Reconciliation Status:** No newer manuscript file covering `task03j_e2_brgdg_v1` or `BP-EGDG v1.2` exists in the repository. Therefore, E2 manuscript reconciliation is **PENDING** and `VERIFIED_AGAINST_MANUSCRIPT` must NEVER be transferred from Rev 292 onto E2 metrics.
