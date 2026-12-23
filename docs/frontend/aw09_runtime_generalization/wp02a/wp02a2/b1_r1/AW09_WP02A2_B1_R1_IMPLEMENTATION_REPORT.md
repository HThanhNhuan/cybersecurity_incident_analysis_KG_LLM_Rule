# AW09-WP02A.2-B1-R1 — Implementation Report

**Document ID:** `AW09_WP02A2_B1_R1_IMPLEMENTATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1-R1` (Targeted Correction, Isolation & Scientific Contract Closure)  
**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Status:** `AW09_WP02A2_B1_R1_READY_FOR_REVIEW`

---

## 1. Objective & Scope Discipline

`AW09-WP02A.2-B1-R1` closes the targeted isolation, regression reconciliation, fail-closed attribution, and prompt/invocation integrity requirements raised under `AW09_WP02A2_B1_TARGETED_CORRECTION_REQUIRED` while preserving the `AW09-WP02A.2-B1` architecture and all `C1`–`C10` validation semantics unchanged.

Every production and test modification remained strictly inside the previously authorized B1 allowlist (`4` production files + `2` test files + `b1_r1/` deliverables and isolation runner), with **zero** files outside B1 allowlist edited (`0` additional reviewer authorizations required):
- [`wp02a2_b1_r1_correction_inventory.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_r1_correction_inventory.json) (recorded pre-edit)
- [`wp02a2_b1_vs_r1_delta.patch`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_vs_r1_delta.patch) (`SHA-256`: `aa19d351fa040cf23d4607c8976f2239274c3cf23857689e08c12b2b18d6b762`)

---

## 2. Targeted Technical Remediation (`R1-01` – `R1-05`)

1. **`R1-01` — Strict Isolated Execution Harness:**
   - Implemented [`isolated_test_runner.py`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py) (`602` lines), copying `data/app.db` to an ephemeral `TEMP` directory via `APP_DATABASE_URL`, suppressing workspace `.env` via environment overrides plus `dotenv.load_dotenv` / `dotenv.dotenv_values` neutralization, blocking non-loopback sockets, blocking writes/deletes/writable-SQLite opens on all protected directories (`data/**`, `outputs/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `scratch/thesis_reference/**`, `wp01`–`b1` docs/archives), and executing mandatory pre-flight write/network negative controls (`wp02a2_b1_r1_isolation_selftest.json`) before every run.
2. **`R1-02` — Matched Pre-B1 vs Post-B1-R1 Reconciliation & Version-Aware Regression Tests:**
   - Executed matched isolated pre-B1 (reconstructed from `WP02A.1-R2`/`R1`/`WP02A.1` snapshots + `git HEAD`) vs post-B1-R1 runs (`logs/r1_pre_vs_post_reconciliation.json`) separating intentional B1 runtime contract transitions from pre-existing baseline failures and environment-dependent failures without editing non-allowlisted tests.
   - Added `test_r1_02_version_aware_b1_ablation_and_zero_contribution_contract` in [`test_wp02a2_lineage_and_attribution.py`](file:///c:/CT502H/thesis-cti/tests/integration/test_wp02a2_lineage_and_attribution.py).
3. **`R1-03` — Fail-Closed Claim Attribution (`build_evidence_claim_attribution`):**
   - Tightened [`detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py#L1669-L2052): `serialized_evidence_ids=None` no longer defaults `is_serialized=True`; `serialized_invocation_id` is checked non-blank and matched against `expected_invocation_id`; `provenance_requirements_satisfied` defaults to `False`; missing (`UNKNOWN_ORIGIN`) or conflicting (`origin_conflict=True`) origins block promotion.
4. **`R1-04` — Structured Prompt Verification & Invocation Correlation:**
   - Hardened [`prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_exposure_verifier.py) to reject duplicate and conflicting `graph_context` triples (`DUPLICATE_GRAPH_TRIPLE`, `CONFLICTING_DUPLICATE_GRAPH_TRIPLE`), fail closed on missing `trusted_context` (`FAILED_MISSING_TRUSTED_CONTEXT`), fail verification when `prompt_empty_body_ids` is non-empty, and verify `expected_invocation_id == observed_invocation_id` (`FAILED_INVOCATION_MISMATCH`).
   - Updated [`detection_spec_service.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py) (attaching `serialized_prompt_evidence` cleanly on repair call exceptions too) and [`generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) so Stage 8 & Stage 9 correlate strictly to the actual winning invocation (`REPAIR_DRAFT` when repair replaced spec vs `PRIMARY_DRAFT` when primary was kept or repair rejected), propagate only body-verified evidence IDs when `verification_status == "VERIFIED"`, and record separate statuses for prompt construction, serialization, envelope verification, dispatch, and external execution.
5. **`R1-05` — Prospective Eligibility Boundary Preserved:**
   - Preserved all `218` historical `benchmark_ground_truth` nodes intact in `outputs/kg_v1_runtime/` (`1,290/1,290` protected paths unchanged); current runtime graphs remain marked `prospective_evaluation_eligible = False` (`INELIGIBLE_PROHIBITED_SCENARIO_OR_EVAL_MATERIAL`), and R2 residual limitations `RES-01`–`RES-06` remain preserved.
