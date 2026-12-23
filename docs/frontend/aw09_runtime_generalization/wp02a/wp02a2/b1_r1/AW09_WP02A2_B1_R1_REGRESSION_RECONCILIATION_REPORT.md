# AW09-WP02A.2-B1-R1 — Regression Contract Reconciliation Report (`R1-02`)

**Document ID:** `AW09_WP02A2_B1_R1_REGRESSION_RECONCILIATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1-R1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Matched Pre-B1 vs Post-B1-R1 Isolated Execution (`logs/r1_pre_vs_post_reconciliation.json`)

An isolated temporary copy of the pre-B1 codebase was constructed using archived `WP02A.1-R2`, `WP02A.1-R1`, `WP02A.1` snapshots and `git HEAD` for cleanly unmodified files (noting transparently that `detection_spec_validator.py` retained its pre-B1 `C1`–`C10` validation baseline without calling B1-only attribution, corroborated identically by historical `WP02A.1-R1` JUnit XMLs `wp02a1_r1_full_unit_api_app.xml` and `wp02a1_r1_full_integration.xml`). Both pre-B1 and post-B1-R1 runs executed under `isolated_test_runner.py`.

---

## 2. Reconciled Classification of Every Observed B1 / R1 Failure

| Test Case / ID | Pre-B1 Isolated | Post-B1-R1 Isolated | Exact Root Cause | Classification |
|---|---|---|---|---|
| `tests/integration/test_stage8_provenance_and_field_grounding.py::test_stage8_persistence_and_stage9_field_decisions` | **PASS** (`9/9` in `r1_matched_pre_b1_integration.log`) | **FAIL** (`assert 10 == 0`) | Legacy assertion expected pre-B1 stub `kg_triples_injected_count == 0`; B1 genuinely injects & verifies `10` connected KG triples in Stage 7+8 prompt serialization. | **Intentional B1 Runtime Contract Evolution** |
| `tests/integration/test_ablation_flat_vs_kg.py::test_controlled_ablation_case_01` | **PASS** (`9/9`) | **FAIL** (`assert 1 == 0`) | Legacy assertion expected old zero-KG fusion outcome `diff["kg_only_fusion_evidence_count"] == 0`; B1 genuinely selects `1` KG-only evidence item while keeping upstream retrieval identical. | **Intentional B1 Runtime Contract Evolution** |
| `tests/integration/test_ablation_case_02.py::test_controlled_ablation_case_02` | **PASS** (`9/9`) | **FAIL** (`assert 1 == 0`) | Legacy assertion expected `diff["kg_only_fusion_evidence_count"] == 0`; B1 genuinely selects `1` KG-only evidence item on Case 02. | **Intentional B1 Runtime Contract Evolution** |
| `tests/api/test_api_research_ablation.py::test_research_ablation_fails_when_llm_disabled` | **PASS** | **PASS** | Failed ONLY in un-isolated B1 run (`200 == 409`) because workspace `.env` was loaded when un-isolated; passes 100% cleanly under R1 `.env` suppression (`409 LLM_GENERATION_DISABLED`). | **Environment-Dependent Failure (Resolved by R1-01 Isolation)** |
| `tests/integration/test_stage8_provenance_and_field_grounding.py::test_protected_database_checksum_unmodified` & 4 AW-07 DB hash tests (B1 transient) | **PASS** | **PASS** | Failed transiently in B1 ONLY after un-isolated `test_fresh_ticket_workflow.py` wrote 1 row (`f9955823...`) to `data/app.db`; never occurs under R1-01 isolation (`1,290/1,290` intact throughout). | **Isolated Test Incident Eliminated by R1-01** |
| `tests/unit/test_aw07_v02_c01_focused_provenance.py::test_source_manifest_and_event_ledger_hash_consistency` | **FAIL** (`Phase5Evaluation.vue`: expected `5142c2b2...`, disk `8aaf514b...`) | **FAIL** (identical) | Superseded `AW-08` frontend update to untouched `Phase5Evaluation.vue` predating B1 (also failed in historical `wp02a1_r1_full_unit_api_app.xml`). | **Pre-Existing Non-B1 Baseline Mismatch** |
| `tests/api/test_api_phase4_evidence.py` (`test_stage9_diagnostics_run_b`, `run_d4_claim_mismatch`, `upstream_failure`) | **FAIL** (all 3 identical) | **FAIL** (all 3 identical) | Pre-existing drift in untouched `Phase4EvidenceService` (`recalculated_validated_confidence == None`, missing `decomp["status"]`, `'SKIPPED' == 'BLOCKED'`), predating B1 (`wp02a1_r1_full_unit_api_app.xml`). | **Pre-Existing Non-B1 Baseline Drift** |
| `tests/test_app44b_scientific_validity.py::test_negative_control_8_archived_experiment_records_and_provider_sensitivity` | **FAIL** (`expected 10555ae7...`, disk `a2d15ee0...`) | **FAIL** (identical) | Historical `data/app.db` SHA-256 expectation predates `AW-07`/`R2`/`B1` baseline (`a2d15ee0...`). | **Historical Baseline Mismatch** |
| `test_research_trace_builder_success_run` & `test_generation_workflow_service_no_kg_regression` (R1 Batch C fixture lookup) | N/A | **PASS** in Batch C2 & Batch D | Only errored on fixture lookup (`test_db_session`) when mixed after `tests/api/conftest.py` in the same CLI invocation; pass `100%` cleanly in Batch C2 (`67 passed`) & Batch D. | **Pytest Conftest Invocation Ordering Artifact** |

---

## 3. Separate Version-Aware B1 Regression Verification (`R1-04`, `AC-R1-04`)

Rather than weakening historical assertions in `test_stage8_provenance_and_field_grounding.py`, `test_ablation_flat_vs_kg.py`, or `test_ablation_case_02.py`, non-allowlisted tests remain **untouched**, and [`test_r1_02_version_aware_b1_ablation_and_zero_contribution_contract`](file:///c:/CT502H/thesis-cti/tests/integration/test_wp02a2_lineage_and_attribution.py) explicitly verifies under full R1-01 isolation (`18/18 PASS` in Batch A):
1. Identical upstream flat retrieval (`flat_retrieval_eids == kg_retrieval_eids`);
2. Zero KG contamination in `FLAT_RETRIEVAL_NO_KG` (`kg_candidate_count == 0`, `kg_triples_injected_count == 0`, `graph_triple_lineage["SERIALIZED"]["count"] == 0`);
3. Legitimate KG-only evidence admission (`kg_only_fusion_evidence_count >= 1`) and exact serialized triple accounting (`10` triples injected & verified);
4. Excluded candidates disjoint from `INCLUDED`, `SERIALIZED`, and `VERIFIED`;
5. Genuine zero-contribution preservation when KG yields 0 expansions (`generation_architecture == "KG_ASSISTED"`, `kg_only_fusion_evidence_count == 0`, `kg_triples_injected_count == 0`).
