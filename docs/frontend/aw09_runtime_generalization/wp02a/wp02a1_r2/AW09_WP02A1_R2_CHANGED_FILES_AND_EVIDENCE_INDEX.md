# AW09-WP02A.1-R2 — Changed Files & Evidence Index

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**Gate:** `AW09-WP02A.1-R2`  

---

## 1. Diff Audit Summary

From [wp02a1_r2_diff_audit.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_diff_audit.json) (measured cleanly against post-R1 baseline [wp02a1_r1_after_fingerprints.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_after_fingerprints.json)):
- **Files before R2:** `1,025`
- **Files after R2:** `1,027`
- **Authorized modified files:** `14`
- **Authorized new files:** `2`
- **Unexpected modified / new / missing files:** `0` / `0` / `0`

---

## 2. Modified Files (14 Total)

| # | Path | Before SHA-256 (`Size`) | After SHA-256 (`Size`) | Snapshot |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `backend/api/routes/generation.py` | `f07246af99eb8dd0bdd34b85a86bc0aae12350f05e73b150bcd669cf48d1f8dd` (`14,607`) | `a4d9c8ccf8efaeaf7ca17296329055b16e4aade0600b2fe97a9b80d5de2a5014` (`14,714`) | `snapshots/backend__api__routes__generation.py` |
| 2 | `backend/application/dto/generation_dto.py` | `325b0da5c06bcb483f3f7cf5ba439601e0cc50aeffec67f1e086ad7f9346ca1b` (`10,343`) | `1741a02450433fd17bb3a147f30b7f3cd06fca1d517fdf33573781d1ee3b01b5` (`11,337`) | `snapshots/backend__application__dto__generation_dto.py` |
| 3 | `backend/application/integration/controlled_demo_llm_provider.py` | `8c5ebd9e01c73633e465ccff509f5e26960be7eb6e20151e90fd77df90b79be5` (`15,231`) | `0857f7eb7fb8d4f6795097725af16fb4947f20d8eb9e8bebff10a7e3474832dd` (`16,123`) | `snapshots/backend__application__integration__controlled_demo_llm_provider.py` |
| 4 | `backend/application/integration/llm_runtime_factory.py` | `8856de6344c01bc49c2fcb76860e90a53ec7fdd8231253027f1a6035ef7bc8a5` (`32,943`) | `2b8e1baf1ba85e7bf9b40c3c24858c0c550c4d2564b0cc4d84cd23d287dabb95` (`34,431`) | `snapshots/backend__application__integration__llm_runtime_factory.py` |
| 5 | `backend/application/research_trace/trace_builder.py` | `4edb7d3c20a7052476ec2a9cc6aad93c0e590bb8731ced141849cdd721feb2bc` (`29,252`) | `7a5920f7f86668bb86508ee54fdb42a0d3c589db101371f74b81c394b176a45f` (`32,621`) | `snapshots/backend__application__research_trace__trace_builder.py` |
| 6 | `backend/application/research_trace/trace_models.py` | `223de5af5776b6b385770e02c2bdad7aec2fdc5b25e9c018b3b42c4168cd600f` (`14,664`) | `2b7b75f258ee8403bf8f8b5dd8bca8118a79e458c79ef3924a9b7e46c84ad884` (`15,451`) | `snapshots/backend__application__research_trace__trace_models.py` |
| 7 | `backend/application/services/generation_workflow_service.py` | `19dd0d9ef3de97e92f33bc62c3be79cc3fcec55fc3deef5177b1ae8845de7372` (`104,429`) | `d4f29e8dd042428c731e9dd803cac62d8f6f259139e0e9f986d89349fc290b88` (`106,258`) | `snapshots/backend__application__services__generation_workflow_service.py` |
| 8 | `backend/detection_spec/gemini_provider.py` | `da9a626b54982c7e6d01fbf7ce6b775bb960b203f5f3061952cf263df254bc1f` (`46,463`) | `5002e68399889aaebe891fc6bac8e6347d9f7ceb41d7b75c7032288ebdb2aa7f` (`50,328`) | `snapshots/backend__detection_spec__gemini_provider.py` |
| 9 | `backend/detection_spec/llm_provider.py` | `8d0729bc81074dcbe40ad216a3bfa66d65ff4b8489b169456129f3576b3e985c` (`11,884`) | `0ae091c5b073bce36235e0ca6df10a0b7cf661b15c5b9b00c20656219be4ede9` (`13,096`) | `snapshots/backend__detection_spec__llm_provider.py` |
| 10 | `backend/detection_spec/openai_provider.py` | `4401f8494afee0dffe3f6a1c4e0013a2c670f841f90fa1344bf45f21b9cecc2f` (`44,111`) | `6f2f21693887b10aed1a1c1301a2b770ac9681c257258870450df6b05675d7d6` (`47,426`) | `snapshots/backend__detection_spec__openai_provider.py` |
| 11 | `backend/detection_spec/provider_telemetry.py` | `12497256226c26b01991fe2c452060ee92f19ddcbb9521bd7588ab6cd0f9d426` (`19,114`) | `c8bcf8c1da2ad8f221ba57eca954a74943333e665ef251333f2641427f5d6498` (`47,313`) | `snapshots/backend__detection_spec__provider_telemetry.py` |
| 12 | `frontend/src/__tests__/wp02a1Readiness.spec.ts` | `a08e7a009b2ab17af7bcb2cd60f2f8d369ab562da58d1021af70cfa82cfcca74` (`4,524`) | `afb4054c09985d74580b603843f136fd36d3b171c572b1dfd6543c6f3190acb9` (`6,034`) | `snapshots/frontend__src____tests____wp02a1Readiness.spec.ts` |
| 13 | `frontend/src/services/researchEvidenceService.ts` | `2d285a7749b55ceb818f2cb92c6c479908853c99687741d193a3cc91169b60f4` (`9,265`) | `750142c2bb891547ed8ffa402e7522071079d7ea765c13ba1104ff1f7b213058` (`9,722`) | `snapshots/frontend__src__services__researchEvidenceService.ts` |
| 14 | `tests/unit/test_wp02a1_r1_corrections.py` | `a707258e83962d2a275557d9f0c2ff5025c0b5511ce60258a46163f7b4ad813a` (`18,185`) | `584c6fa57f48204c7aaacabf2e09a2fa414a5c8594451b3a4d17833e598290d6` (`18,449`) | `snapshots/tests__unit__test_wp02a1_r1_corrections.py` |

---

## 3. New Files (2 Total)

| # | Path | After SHA-256 (`Size`) | Snapshot |
| :-: | :--- | :--- | :--- |
| 1 | `tests/unit/test_wp02a1_r2_provenance.py` | `8ce4f76b9f9c46c07dbe3154050a42330e58ed9dd6189b5e17bbc212f8418e6e` (`18,098`) | `snapshots/tests__unit__test_wp02a1_r2_provenance.py` |
| 2 | `tests/integration/test_wp02a1_r2_integration.py` | `0dfed9830e1eac5d5308a53336f47bafa5f5f5f92fc332427d230dd34a15c3ba` (`11,402`) | `snapshots/tests__integration__test_wp02a1_r2_integration.py` |

---

## 4. `wp02a1_r2/` Deliverables Index

### 4.1 Markdown Reports (7 Files)
1. [AW09_WP02A1_R2_IMPLEMENTATION_REPORT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_IMPLEMENTATION_REPORT.md)
2. [AW09_WP02A1_R2_REVIEWER_FINDINGS_CLOSURE_MATRIX.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_REVIEWER_FINDINGS_CLOSURE_MATRIX.md)
3. [AW09_WP02A1_R2_SCIENTIFIC_PROVENANCE_CONTRACT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_SCIENTIFIC_PROVENANCE_CONTRACT.md)
4. [AW09_WP02A1_R2_VERIFICATION_REPORT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_VERIFICATION_REPORT.md)
5. [AW09_WP02A1_R2_REGRESSION_AND_INTEGRITY_REPORT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_REGRESSION_AND_INTEGRITY_REPORT.md)
6. [AW09_WP02A1_R2_CHANGED_FILES_AND_EVIDENCE_INDEX.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_CHANGED_FILES_AND_EVIDENCE_INDEX.md)
7. [AW09_WP02A1_R2_HANDOFF.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/AW09_WP02A1_R2_HANDOFF.md)

### 4.2 Machine-Readable Artifacts & Snapshots
- [wp02a1_r2_before_fingerprints.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_before_fingerprints.json)
- [wp02a1_r2_after_fingerprints.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_after_fingerprints.json)
- [wp02a1_r2_diff_audit.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_diff_audit.json)
- [wp02a1_r2_protected_before.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_protected_before.json)
- [wp02a1_r2_protected_after.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_protected_after.json)
- [wp02a1_r2_acceptance_criteria.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_acceptance_criteria.json)
- [wp02a1_r2_test_results.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_test_results.json)
- [wp02a1_r2_vitest_results.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_vitest_results.json)
- [wp02a1_r2_pytest_results.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_pytest_results.xml)
- [wp02a1_r2_regression_core.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_regression_core.xml)
- [wp02a1_r2_regression_env_isolated.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r2/wp02a1_r2_regression_env_isolated.xml)
- `snapshots/` (`16` source/test snapshots corresponding 1-for-1 to all modified and new files)
- `AW09_WP02A1_R2_REVIEW.zip` (self-contained review archive of all R2 deliverables)
