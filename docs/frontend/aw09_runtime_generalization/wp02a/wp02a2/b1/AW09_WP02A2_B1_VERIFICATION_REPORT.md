# AW09-WP02A.2-B1 — Offline Verification Report

**Document ID:** `AW09_WP02A2_B1_VERIFICATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Executed Test & Build Suites (Observed Outputs)

Full structured records live in [`wp02a2_b1_structured_test_results.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_structured_test_results.json) alongside raw logs in this folder.

| Suite / Command | Exit Code | Result Summary | Raw Log |
|---|---:|---|---|
| **WP02A.2-B1 New Offline Unit & Integration Suite** (`test_wp02a2_kg_fusion_and_context.py`, `test_wp02a2_prompt_exposure_verifier.py`, `test_wp02a2_lineage_and_attribution.py`) | `0` | **15 passed**, 1 Starlette deprecation warning (`14.70s`) | [`wp02a2_b1_new_tests.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_new_tests.log) |
| **WP02A.1 Offline Regression Suite** (`test_wp02a1_*.py`, 5 files) | `0` | **31 passed**, 1 Starlette warning (`25.95s`) | [`wp02a2_b1_wp02a1_regression.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_wp02a1_regression.log) |
| **Core KG / Fusion / Isolation / Detection Spec Suite** (`test_kg_expansion_service.py`, `test_evidence_fusion.py`, `test_kg_physical_isolation.py`, `test_detection_specification.py`, `test_kg_adaptive_reranking.py`) | `0` | **162 passed** (`15.14s`) | [`wp02a2_b1_core_kg_fusion_spec.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_core_kg_fusion_spec.log) |
| **Broader Runtime / Graph / Grounding / API Set** (`test_fresh_ticket_workflow.py`, `test_grounding_contract_adapter.py`, `test_runtime_graph_loader.py`, `test_kg_strong_expansion.py`, `test_kg_graph_validator.py`, `test_api_inprocess_regression.py`) | `0` | **50 passed**, 1 Starlette warning (`25.50s`) *(see §2 for `data/app.db` note)* | [`wp02a2_b1_broader_regression.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_broader_regression.log) |
| **Frontend Vitest Suite** (`generationRuns`, `research`, `cases`, `systemStatus`) | `0` | **4 files / 212 tests passed** (`6.65s`) | [`wp02a2_b1_frontend_tests.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_frontend_tests.log) |
| **Frontend Prebuild Integrity + TypeScript + Vite Build** (`npm --prefix frontend run build`) | `0` | **PASS** (`71/72` historical + `1/1` approved delta, AW-08 C03 verified, `vue-tsc --noEmit && vite build` in `13.01s`) | [`wp02a2_b1_frontend_build.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_frontend_build.log) |
| **APP-4.4B / 4.4C-SUP / 4.4D Frozen Regression** (`test_app44b_scientific_validity.py`, `test_app44c_sup_*.py`, `test_app44d_*.py`) | `1` | **115 passed, 1 xfailed, 1 failed** (`1.92s`) — pre-existing `data/app.db` hash assertion (`10555ae7...` vs baseline `a2d15ee0...`); all `APP-4.4C-SUP` & `APP-4.4D` passed | [`wp02a2_b1_app44_regression.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_app44_regression.log) |
| **Workflow / Trace / Grounding / Ablation Integration** (`test_application_workflows.py`, `test_research_trace_builder.py`, `test_stage8_provenance_and_field_grounding.py`, `test_generation_workflow_no_kg_regression.py`, `test_ablation_flat_vs_kg.py`, `test_ablation_case_02.py`) | `1` | **29 passed, 4 failed** (`30.36s`) — see exact root causes in §2 | [`wp02a2_b1_workflow_trace_ablation.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_workflow_trace_ablation.log) |
| **Broader API & Unit Sweep** (`tests/api/ tests/unit/`) | `1` | **182 passed, 8 failed** (`118.17s`) — 4 transient DB hash (resolved & re-verified PASS), 3 pre-existing `Phase4EvidenceService`, 1 un-isolated `.env` check (see §2) | [`wp02a2_b1_api_and_unit_regression.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_api_and_unit_regression.log) |
| **Post-DB-Restore AW-07 & Ablation Recheck** (`test_aw07_production_contract.py`, `test_aw07_v02_c01_focused_provenance.py`, `test_api_research_ablation.py`) | `1` | **23 passed, 2 failed** (`48.30s`) — all 3 `data/app.db` SHA-256 assertions PASS (`a2d15ee0...`) | [`wp02a2_b1_aw07_and_ablation_recheck.log`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_aw07_and_ablation_recheck.log) |

---

## 2. Honest Reporting of Non-Allowlisted Test Failures & Incidents (`B0-F10`)

Per `B0-F10`, non-allowlisted test files were **never modified**; all non-zero exits are disclosed transparently:

1. **Legacy Assertions Expecting Pre-B1 Zero-KG Behavior (3 integration failures):**
   - `tests/integration/test_stage8_provenance_and_field_grounding.py::test_stage8_persistence_and_stage9_field_decisions`: fails `assert meta_7.get("kg_triples_injected_count") == 0` because Stage 7+8 now genuinely injects and serializes `10` connected KG triples (`10 == 0`).
   - `tests/integration/test_ablation_flat_vs_kg.py::test_controlled_ablation_case_01` and `tests/integration/test_ablation_case_02.py::test_controlled_ablation_case_02`: fail `assert diff["kg_only_fusion_evidence_count"] == 0` because Stage 6 now genuinely selects `1` KG-discovered item (`1 == 0`) while keeping upstream flat retrieval identical (`upstream_retrieval_identical is True`).
2. **Pre-Existing Hash & Service Drift Outside B1 Scope:**
   - `tests/test_app44b_scientific_validity.py::test_negative_control_8_archived_experiment_records_and_provider_sensitivity` expects `10555ae7...` for `data/app.db` vs pre-B1 baseline `a2d15ee0...`.
   - `tests/unit/test_aw07_v02_c01_focused_provenance.py::test_source_manifest_and_event_ledger_hash_consistency` expects an older `Phase5Evaluation.vue` SHA-256 (`5142c2b2...` vs untouched pre-B1 `8aaf514b...`).
   - `tests/api/test_api_phase4_evidence.py` (`test_stage9_diagnostics_run_b`, `test_stage9_diagnostics_run_d4_claim_mismatch`, `test_stage9_diagnostics_upstream_failure`): pre-existing drift in untouched `Phase4EvidenceService`.
3. **Transient `data/app.db` Leak During Legacy `test_fresh_ticket_workflow.py` & Exact Byte Restoration:**
   - Pre-existing non-isolated test `tests/integration/test_fresh_ticket_workflow.py::test_post_tickets_persists_and_exposes_st1` uses `TestClient(app)` without a DB override, writing 1 row (`TICKET-ST1-PERSIST-d9c3a4bd`) to `data/app.db` during `RUN-BROADER-REGRESSION-SET` (causing `test_stage8_provenance_and_field_grounding.py::test_protected_database_checksum_unmodified` and 4 AW-07 DB checks to report hash `f9955823...`).
   - Verified every table row-by-row against identical pre-B1 baseline copy `data/staging/prospective_staging_exp-prosp-01.db` (`Safe exact 1-row restore check: True`), restored `data/app.db` bit-for-bit to `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`, and re-verified all AW-07 DB invariant tests PASS plus `1,261 / 1,261` protected manifest match.
4. **Live-External-LLM Guard & Pre-Existing Test Disclosure:**
   - All WP02A.2-B1 implemented code, all `15/15` new `test_wp02a2_*.py` tests, and the [`wp02a2_b1_representative_lineage.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_representative_lineage.json) run executed strictly offline (`LLM_GENERATION_ENABLED=false`, `ControlledTestLLMProvider`, mocked provider transports, `actual_external_dispatch_count=0`).
   - **Transparent disclosure:** When running the un-allowlisted pre-existing API suite (`tests/api/`), legacy test `tests/api/test_api_research_ablation.py::test_research_ablation_fails_when_llm_disabled` clears only `app.state.ablation_llm_provider = None` without overriding `LLMRuntimeFactory.get_llm_provider` or setting `LLM_GENERATION_ENABLED=false`. Because workspace `.env` had Gemini configured (`LLMRuntimeFactory.probe_readiness() == "AVAILABLE"`), `TestClient` resolved `GeminiProvider` and returned HTTP `200` (`assert 200 == 409` FAILED). WP02A.2-B1 itself made zero deliberate live LLM probes, and this legacy API test should not be treated as offline-isolated when a `.env` file configures a live vendor.

---

## 3. Historical Scope Note (Preserved Invariant)

- The historical `46` `KG_ASSISTED` runs reported under `AW09-WP01` / `WP02A.0` / `WP02A.1` were executed **before** `AW09-WP02A.2-B1` and remain **unmodified historical evidence** (`evidence_lineage_status = "NOT_RECORDED"`). Runtime effectiveness of KG contribution for actual external LLM generalization remains unmeasured pending post-B1 evaluation under an authorized future phase.
