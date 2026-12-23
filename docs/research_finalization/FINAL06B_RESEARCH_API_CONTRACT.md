# FINAL06B Research API Contract

## Endpoint

- `GET /api/v1/research/e2-summary` (strictly read-only; `POST` returns `405 Method Not Allowed`; fails closed with HTTP `503` if manifest SHA-256 mismatches or required frozen artifacts are missing)

## Top-Level Typed Sections (`E2ResearchSummaryResponse` in `frontend/src/types/cases.ts`)

1. `research_identity` (`E2ResearchIdentity`): `methodology_version`, `research_decision`, `manifest_sha256`, `manifest_verified`, `manuscript_reconciliation_status`, `historical_manuscript_scope`, `task05c_status`.
2. `cohort_summary`: `total_cases` (16), `positive_cases` (15), `control_cases` (1), `configs_count` (5), `total_cells` (80), `deterministic_cells` (32), `llm_cells` (48), `compiled_rule_instances_total` (57), `total_evaluation_ledger_rows` (285).
3. `m3_highlights`: `compiled_positive` (13/15), `abstained_total` (3), `structural_coverage` (10/15), `provisional_core_alignment` (6/15), `provisional_full_completeness` (3/15), `provisional_partial_completeness` (10/15), `provisional_scope_breakdown`, `cohort_e2e_attack_recall` (`11/17 (64.71%)`), `kg_compiled_provenance` (`23 FLAT_ONLY, 12 BOTH, 0 GRAPH_ONLY`).
4. `llm_closure_accounting`: `total_llm_cells` (48), `response_backed_cells` (39), `new_live_requests` (37), `reused_identical_batch_responses` (2), `deterministic_abstention_cells` (9), `unique_persisted_responses` (37), latency and token aggregates from `FINAL01_COMPUTATIONAL_COST.json`.
5. `comparative_configs` (`E2ConfigComparativeRow[]`): `D-A`, `D-G`, `M2_A`, `M2_B`, `M3` with separate Conditional (`Precision`, `Recall`, `F1`, `FPR`, `Determinate`) and End-to-End (`e2e_attack_recall_pct`, `e2e_attack_recall_fraction`) fields, plus backward-compatible `compiled_rules`, `abstained_cells`, `provisional_full`, `provisional_core_aligned_csv`.
6. `case_config_matrix` (`E2CaseConfigCell[]`, 80 rows): `16 x 5` matrix joining `FINAL01_80_CELL_EXPERIMENTAL_REGISTRY.csv`, `FINAL02_80_CELL_SEMANTIC_OUTCOME_REGISTER.csv`, and `FINAL01_285_EVENT_LEDGER.csv`.
7. `semantic_assessment`, `kg_contribution`, `benign_robustness`, `supplementary_bp_egdg`, `metric_provenance`, `artifact_integrity`, `limitations`.
