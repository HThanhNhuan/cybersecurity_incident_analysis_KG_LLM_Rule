# AW09-WP02A.2-B1-R1 — Changed Files & Evidence Index

**Document ID:** `AW09_WP02A2_B1_R1_CHANGED_FILES_AND_EVIDENCE_INDEX.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1-R1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Exact R1 Code Changes (Strictly Inside Existing B1 Allowlist + Isolation Runner)

Verified via [`wp02a2_b1_r1_changed_inventory.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_r1_changed_inventory.json) and [`wp02a2_b1_vs_r1_delta.patch`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/wp02a2_b1_vs_r1_delta.patch) (`SHA-256`: `aa19d351fa040cf23d4607c8976f2239274c3cf23857689e08c12b2b18d6b762`):

| Category | File | Lines | Bytes | R1 SHA-256 Prefix | Snapshot Copy |
|---|---|---:|---:|---|---|
| Production (B1 Allowlist) | [`generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) | 2,858 | 143,172 | `c911d34b01080593` | `snapshots/backend/application/services/generation_workflow_service.py` |
| Production (B1 Allowlist) | [`detection_spec_service.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py) | 350 | 15,986 | `c61be8f80eb5a74f` | `snapshots/backend/detection_spec/detection_spec_service.py` |
| Production (B1 Allowlist) | [`detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) | 2,052 | 105,216 | `1ce400f8c5fcf50f` | `snapshots/backend/detection_spec/detection_spec_validator.py` |
| Production (B1 Allowlist) | [`prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_exposure_verifier.py) | 572 | 25,495 | `afa48fd3be50d1dd` | `snapshots/backend/detection_spec/prompt_exposure_verifier.py` |
| Test (B1 Allowlist) | [`test_wp02a2_lineage_and_attribution.py`](file:///c:/CT502H/thesis-cti/tests/integration/test_wp02a2_lineage_and_attribution.py) | 1,007 | 45,347 | `21bf737552fef631` | `snapshots/tests/integration/test_wp02a2_lineage_and_attribution.py` |
| Test (B1 Allowlist) | [`test_wp02a2_prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a2_prompt_exposure_verifier.py) | 380 | 17,578 | `26db77e9c6e8739c` | `snapshots/tests/unit/test_wp02a2_prompt_exposure_verifier.py` |
| Isolation Runner (`b1_r1/`) | [`isolated_test_runner.py`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/isolated_test_runner.py) | 602 | 22,075 | `733bd8cffeb1cc1c` | `isolated_test_runner.py` |

Zero files outside the B1 allowlist + `b1_r1/` directory were added, deleted, or modified (`0` extra authorizations required).

---

## 2. Reports, Manifests, Logs & Archive Index (`docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/`)

- **Required Reports (8) + Pre-Edit Inventory (1):**
  - [`AW09_WP02A2_B1_R1_IMPLEMENTATION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_IMPLEMENTATION_REPORT.md)
  - [`AW09_WP02A2_B1_R1_ISOLATION_AND_WRITE_PROTECTION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_ISOLATION_AND_WRITE_PROTECTION_REPORT.md)
  - [`AW09_WP02A2_B1_R1_REGRESSION_RECONCILIATION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_REGRESSION_RECONCILIATION_REPORT.md)
  - [`AW09_WP02A2_B1_R1_CLAIM_AND_PROMPT_VERIFICATION_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_CLAIM_AND_PROMPT_VERIFICATION_REPORT.md)
  - [`AW09_WP02A2_B1_R1_ACCEPTANCE_MATRIX.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_ACCEPTANCE_MATRIX.md)
  - [`AW09_WP02A2_B1_R1_PROTECTED_INTEGRITY_REPORT.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_PROTECTED_INTEGRITY_REPORT.md)
  - [`AW09_WP02A2_B1_R1_CHANGED_FILES_AND_EVIDENCE_INDEX.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_CHANGED_FILES_AND_EVIDENCE_INDEX.md)
  - [`AW09_WP02A2_B1_R1_HANDOFF.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_HANDOFF.md)
- **Machine-Readable Manifests & Logs:**
  - `wp02a2_b1_r1_correction_inventory.json`, `wp02a2_b1_r1_protected_before.json`, `wp02a2_b1_r1_protected_after.json`, `wp02a2_b1_r1_pre_git_status.txt`, `wp02a2_b1_r1_changed_inventory.json`, `wp02a2_b1_vs_r1_delta.patch`, `wp02a2_b1_r1_isolation_selftest.json`, `wp02a2_b1_r1_test_results.json`, `wp02a2_b1_r1_acceptance_criteria.json`, `logs/**`, `snapshots/**`
- **Review Package Archive:** [`AW09_WP02A2_B1_R1_REVIEW.zip`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1_r1/AW09_WP02A2_B1_R1_REVIEW.zip)
