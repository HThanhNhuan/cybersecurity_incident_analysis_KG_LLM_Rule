# AW09-WP02A.2-B1 — Changed Files & Evidence Index

**Document ID:** `AW09_WP02A2_B1_CHANGED_FILES_AND_EVIDENCE_INDEX.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Allowlisted Production & Test Files (`15 + 3 = 18`)

Verified against [`wp02a2_b1_changed_inventory.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_changed_inventory.json) and [`wp02a2_b1_git_diff.patch`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_git_diff.patch) (`284,170` bytes, SHA-256 `d634ef3e71de807137bc36f2d3fa45cebd485ee7f3c32c19ed7c3b20b98cb591`):

| Category | Change Type | File | Lines | Bytes | Snapshot Copy |
|---|---|---|---:|---:|---|
| Production | `MODIFIED` | [`backend/api/schemas/generation.py`](file:///c:/CT502H/thesis-cti/backend/api/schemas/generation.py) | 173 | 6,946 | `snapshots/backend/api/schemas/generation.py` |
| Production | `MODIFIED` | [`backend/application/dto/generation_dto.py`](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py) | 297 | 13,030 | `snapshots/backend/application/dto/generation_dto.py` |
| Production | `MODIFIED` | [`backend/application/research_trace/trace_builder.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py) | 720 | 35,452 | `snapshots/backend/application/research_trace/trace_builder.py` |
| Production | `MODIFIED` | [`backend/application/research_trace/trace_models.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py) | 338 | 16,820 | `snapshots/backend/application/research_trace/trace_models.py` |
| Production | `MODIFIED` | [`backend/application/services/generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) | 2,745 | 137,394 | `snapshots/backend/application/services/generation_workflow_service.py` |
| Production | `MODIFIED` | [`backend/detection_spec/context_assembler.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py) | 717 | 36,820 | `snapshots/backend/detection_spec/context_assembler.py` |
| Production | `MODIFIED` | [`backend/detection_spec/context_models.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_models.py) | 171 | 10,368 | `snapshots/backend/detection_spec/context_models.py` |
| Production | `MODIFIED` | [`backend/detection_spec/detection_spec_service.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py) | 332 | 15,228 | `snapshots/backend/detection_spec/detection_spec_service.py` |
| Production | `MODIFIED` | [`backend/detection_spec/detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) | 2,012 | 102,886 | `snapshots/backend/detection_spec/detection_spec_validator.py` |
| Production | `MODIFIED` | [`backend/detection_spec/prompt_builder.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py) | 224 | 11,525 | `snapshots/backend/detection_spec/prompt_builder.py` |
| Production | `ADDED` | [`backend/detection_spec/prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_exposure_verifier.py) | 513 | 22,375 | `snapshots/backend/detection_spec/prompt_exposure_verifier.py` |
| Production | `MODIFIED` | [`backend/fusion/evidence_fusion_service.py`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py) | 1,274 | 67,151 | `snapshots/backend/fusion/evidence_fusion_service.py` |
| Production | `MODIFIED` | [`backend/fusion/fusion_config.py`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py) | 182 | 7,176 | `snapshots/backend/fusion/fusion_config.py` |
| Production | `MODIFIED` | [`backend/graph/expansion/graph_expansion_service.py`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/graph_expansion_service.py) | 456 | 21,281 | `snapshots/backend/graph/expansion/graph_expansion_service.py` |
| Production | `MODIFIED` | [`backend/graph/expansion/traversal_policy.py`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/traversal_policy.py) | 92 | 3,637 | `snapshots/backend/graph/expansion/traversal_policy.py` |
| Test | `ADDED` | [`test_wp02a2_lineage_and_attribution.py`](file:///c:/CT502H/thesis-cti/tests/integration/test_wp02a2_lineage_and_attribution.py) | 650 | 28,059 | `snapshots/tests/integration/test_wp02a2_lineage_and_attribution.py` |
| Test | `ADDED` | [`test_wp02a2_kg_fusion_and_context.py`](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a2_kg_fusion_and_context.py) | 516 | 20,419 | `snapshots/tests/unit/test_wp02a2_kg_fusion_and_context.py` |
| Test | `ADDED` | [`test_wp02a2_prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a2_prompt_exposure_verifier.py) | 310 | 13,426 | `snapshots/tests/unit/test_wp02a2_prompt_exposure_verifier.py` |

---

## 2. Reports, Machine-Readable Artifacts & Logs Index

Directory: `docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/`

- **Markdown Reports (10):**
  - [`AW09_WP02A2_B1_REVIEWER_DECISION_AND_DESIGN_LOCK.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_REVIEWER_DECISION_AND_DESIGN_LOCK.md)
  - [`AW09_WP02A2_B1_IMPLEMENTATION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_IMPLEMENTATION_REPORT.md)
  - [`AW09_WP02A2_B1_REVIEWER_FINDINGS_CLOSURE_MATRIX.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_REVIEWER_FINDINGS_CLOSURE_MATRIX.md)
  - [`AW09_WP02A2_B1_KG_SCORING_AND_SELECTION_CONTRACT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_KG_SCORING_AND_SELECTION_CONTRACT.md)
  - [`AW09_WP02A2_B1_LINEAGE_AND_PROMPT_EXPOSURE_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_LINEAGE_AND_PROMPT_EXPOSURE_REPORT.md)
  - [`AW09_WP02A2_B1_PAIRED_ISOLATION_AND_CLAIM_ATTRIBUTION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_PAIRED_ISOLATION_AND_CLAIM_ATTRIBUTION_REPORT.md)
  - [`AW09_WP02A2_B1_VERIFICATION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_VERIFICATION_REPORT.md)
  - [`AW09_WP02A2_B1_REGRESSION_AND_INTEGRITY_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_REGRESSION_AND_INTEGRITY_REPORT.md)
  - [`AW09_WP02A2_B1_CHANGED_FILES_AND_EVIDENCE_INDEX.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_CHANGED_FILES_AND_EVIDENCE_INDEX.md)
  - [`AW09_WP02A2_B1_HANDOFF.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_HANDOFF.md)
- **Machine-Readable JSON / Diffs / Snapshots:**
  - `wp02a2_b1_allowlist.json`, `wp02a2_b1_proposed_acceptance_criteria.json`, `wp02a2_b1_protected_before.json`, `wp02a2_b1_protected_after.json`, `wp02a2_b1_pre_git_status.txt`, `wp02a2_b1_changed_inventory.json`, `wp02a2_b1_git_diff.patch`, `wp02a2_b1_structured_test_results.json`, `wp02a2_b1_representative_lineage.json`, `snapshots/**`
- **Verification Logs:**
  - `wp02a2_b1_new_tests.log`, `wp02a2_b1_wp02a1_regression.log`, `wp02a2_b1_core_kg_fusion_spec.log`, `wp02a2_b1_broader_regression.log`, `wp02a2_b1_frontend_tests.log`, `wp02a2_b1_frontend_build.log`, `wp02a2_b1_app44_regression.log`, `wp02a2_b1_workflow_trace_ablation.log`, `wp02a2_b1_api_and_unit_regression.log`, `wp02a2_b1_aw07_and_ablation_recheck.log`
- **Review Package Archive:** `AW09_WP02A2_B1_REVIEW.zip`
