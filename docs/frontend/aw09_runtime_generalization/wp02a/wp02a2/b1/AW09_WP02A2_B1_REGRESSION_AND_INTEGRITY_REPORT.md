# AW09-WP02A.2-B1 — Regression & Protected Integrity Report

**Document ID:** `AW09_WP02A2_B1_REGRESSION_AND_INTEGRITY_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Protected Baseline & Allowlist Integrity (`B0-F10`)

- **Pre-implementation baseline:** [`wp02a2_b1_protected_before.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_protected_before.json) (`1,261` protected paths across `data/**`, `outputs/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, prior `wp01`/`wp02a` docs and archives, `scratch/thesis_reference/**`, `frontend/**`, and all `backend/**` & `tests/**` files outside [`wp02a2_b1_allowlist.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_allowlist.json)).
- **Post-implementation rescan:** [`wp02a2_b1_protected_after.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_protected_after.json)
  - `before_manifest_count`: `1261`
  - `matched_count`: **`1261`**
  - `modified_count`: **`0`**
  - `missing_count`: **`0`**
  - `unauthorized_changes_outside_allowlist`: **`[]`**
  - `integrity_status`: **`PASS`**
- **Verified `data/app.db` integrity:** Restored from identical pre-B1 copy after transient `test_fresh_ticket_workflow.py` test leak (see [`AW09_WP02A2_B1_VERIFICATION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_VERIFICATION_REPORT.md)), SHA-256 verified at `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5` both by `wp02a2_b1_protected_after.json` and post-restore AW-07 DB invariant tests.

---

## 2. Backward Compatibility & Readback Safety

1. **Frontend Compatibility & Frozen Build:**
   - `frontend/src/types/generation.ts` and UI bundles required zero changes (`0` frontend files touched).
   - Vitest (`4` files, `212/212` tests), `prebuild` (`71/72` historical + `1/1` approved delta, AW-08 C03 verified), `vue-tsc --noEmit`, and `vite build` all passed cleanly (`exit_code = 0`).
2. **Legacy DB Row Readback (`test_b0_f08_nc5_legacy_missing_metadata_not_coerced_to_zero`):**
   - Historical DB rows without Stage 4–9 lineage metadata return `evidence_lineage_status = "NOT_RECORDED"`, `evidence_lineage = None`, `graph_triple_lineage = None` across `GenerationRunDTO`, `GenerationRunResponse`, and `ResearchIntegrationTrace` — never coerced to `0`.
3. **WP02A.1 Offline Continuity:**
   - `31/31` WP02A.1 / R1 / R2 unit & integration tests passed with `exit_code = 0`.
4. **Core KG / Fusion / Isolation / Detection Spec Continuity:**
   - `162/162` existing tests across `test_kg_expansion_service.py`, `test_evidence_fusion.py`, `test_kg_physical_isolation.py`, `test_detection_specification.py`, and `test_kg_adaptive_reranking.py` passed with `exit_code = 0`.

---

## 3. Environment & Scope Caveats

- All WP02A.2-B1 new verification, ablation representation, and envelope checks ran **without live network execution** (`LLM_GENERATION_ENABLED=false`, mocked envelopes, `ControlledTestLLMProvider`). No operating-system firewall sandbox disabled network sockets at the kernel level during pre-existing API test runs, as transparently disclosed in Section 2.4 of [`AW09_WP02A2_B1_VERIFICATION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/AW09_WP02A2_B1_VERIFICATION_REPORT.md).
- Full `tests/integration/` historical DB-hash and pre-B1 zero-KG assertions are documented cleanly and preserved unmodified per `B0-F10`.
