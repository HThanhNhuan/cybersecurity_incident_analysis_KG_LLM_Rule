# AW09-WP02A.2-B1-R1 — Protected Integrity Report

**Document ID:** `AW09_WP02A2_B1_R1_PROTECTED_INTEGRITY_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1-R1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Before & After Cryptographic Manifest Rescan

- **Pre-R1 Manifest:** [`wp02a2_b1_r1_protected_before.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_r1_protected_before.json) (`1,290` paths covering `data/**`, `outputs/**`, `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, `scratch/thesis_reference/**`, `frontend/**`, `wp01`/`wp02a0`/`wp02a1`/`wp02a1_r1`/`wp02a1_r2`/`wp02a2` B0 & B1 packages/archives, and all non-allowlisted `backend/**` & `tests/**` files).
- **Post-R1 Manifest:** [`wp02a2_b1_r1_protected_after.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_r1_protected_after.json)
  - `before_manifest_count`: `1290`
  - `matched_count`: **`1290`**
  - `modified_count`: **`0`**
  - `missing_count`: **`0`**
  - `unauthorized_changes_outside_r1_allowlist`: **`[]`**
  - `integrity_status`: **`PASS`**

---

## 2. Specific Protected Artifact Verification

- **`data/app.db`:** Exact SHA-256 `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5` preserved before, during, and after every test batch (never written and never relied on post-test restoration).
- **`outputs/kg_v1_runtime/` & `218` `benchmark_ground_truth` nodes (`R1-05`):** Completely preserved without deletion or rewriting; non-isolated runtime graphs remain explicitly ineligible for prospective evaluation (`prospective_evaluation_eligible = False`).
- **Frozen Research Packages & Authoritative Manuscript:** `docs/research/**`, `docs/experiments/**`, `app44c_sup_v3_freeze_package/**`, `AW08_C03_FINAL_CLOSURE_REVIEW.zip`, `scratch/thesis_reference/ThesisTemplate (2).docx`, and `frontend` prebuild verification (`71/72` historical + `1/1` approved delta, AW-08 C03 verified) all remain `100%` intact.
- **No Commit / Push / Merge:** Repository workspace remains uncommitted for reviewer inspection.
