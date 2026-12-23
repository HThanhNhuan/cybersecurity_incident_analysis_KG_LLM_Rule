# FINAL06D Handoff to Pipeline Bottleneck Audit

*(Inventory only — no FINAL07 analysis or methodology changes performed.)*

## 1. Live Application Runs (`data/app_ollama_smoke.db`)
- **Run 001** (`TKT-FINAL04C-SMOKE-001`, Run ID `073637e9-2101-4f85-9e0c-ca8957be994c`): `ABSTAINED` (`NO_SUPPORTED_CANDIDATE_MAPPING`, 0 Ollama dispatches). Artifacts under `data/run_artifacts/073637e9-2101-4f85-9e0c-ca8957be994c/`.
- **Run 002** (`TKT-FINAL04C-SMOKE-002`, Run ID `79dea520-7115-4e02-bf46-dd8107e354ed`): `FAILED` (`BEHAVIORAL_VERIFICATION_REJECTED`, `INVALID_MODEL_OBSERVATION_ID:REQ_02`, 1 Ollama dispatch). Artifacts under `data/run_artifacts/79dea520-7115-4e02-bf46-dd8107e354ed/`.
- **Run 003** (`TKT-FINAL04C-SMOKE-003`, Run ID `4b388066-3ed8-4ed0-8f16-5f69cc3bb568`, Rule `dba23720-bc8b-4679-bfb4-e5905f314087`, Evaluation `b16c392e-b54a-4709-ba1e-cdbce02d89d9`): `COMPLETED` (`RULE_READY`), evaluated on `app_eval_smoke003_hidden_window_v1@1.0.0` (`TP=2, FP=2, TN=3, FN=0, EV-08 UNKNOWN`). Artifacts under `data/run_artifacts/4b388066-3ed8-4ed0-8f16-5f69cc3bb568/`.

## 2. E2 Primary Research Artifacts (`docs/research_finalization/` & `docs/research_refinement/`)
- Manifest: `docs/research_refinement/task03j_e2_execution_closure/TASK03J_E2_CLOSURE_EXECUTION_MANIFEST.json`
- 80-Cell Registry: `docs/research_finalization/final01_comparative_evaluation/FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv`
- 285-Event SIED Ledger: `docs/research_finalization/final01_comparative_evaluation/FINAL01_285_EVENT_LEDGER.csv`
- Benign Robustness Ledger: `docs/research_finalization/final01_comparative_evaluation/FINAL01_BENIGN_ROBUSTNESS_LEDGER.csv`
- Predicate Lineage Audit: `docs/research_finalization/final01_comparative_evaluation/FINAL01_PREDICATE_LINEAGE_AUDIT.csv`
- 57-Rule Semantic Assessments: `docs/research_finalization/final02_semantic_review/FINAL02_57_RULE_SEMANTIC_ASSESSMENTS.csv`
- Core Behavioral Alignment: `docs/research_finalization/core_behavioral_alignment/M3_15_TICKET_BEHAVIORAL_ALIGNMENT.csv`
- Supplementary Task05B BP-EGDG v1.2: `docs/research_refinement/task05b_final_evaluation/TASK05B_REJECTION_ROOT_CAUSE.csv`, `TASK05B_32_CELL_RESULTS.csv`, `TASK05B_COMPARATIVE_METRICS.json`

## 3. Known Unresolved Pipeline Issues & Missing Causal Evidence
- **ST / Extraction:** Run 001 missing action candidate mapping; Run 003 / M3 `OVERLY_BROAD` scope (`8/13` M3 rules, e.g., WindowStyle flag without `Hidden` value); Task05B `extract_typed_behavioral_claims_v31` dropping non-Image claims (`5 C0_V41_REJECTED`).
- **Retrieval & KG:** Zero `GRAPH_ONLY` compiled predicates in E2 (`23 FLAT_ONLY, 12 BOTH, 0 GRAPH_ONLY`); Run 003 KG traversal occurred without graph-attributed compiled predicates (`0` graph entries in effective request).
- **LLM & Verification:** Run 002 observation ID hallucination prior to short alias mapping; `M2_A` / `M2_B` rejections vs `M3` abstentions (`3` in M3).
- **Missing Evidence Constraints:** Pre-alias Run 001 full 50-result retrieval scores were not persisted in full; E2 paired comparisons show aggregate/common-case DNF parity (`12/12` D-G vs D-A, `10/12` M3 vs D-G) rather than causal ablation of isolated graph-only paths.
