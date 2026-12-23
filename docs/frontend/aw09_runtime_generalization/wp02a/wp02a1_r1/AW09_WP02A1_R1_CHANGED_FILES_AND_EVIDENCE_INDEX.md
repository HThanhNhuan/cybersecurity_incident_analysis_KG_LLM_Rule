# AW09-WP02A.1-R1 — Changed Files & Evidence Index

**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**Gate:** `AW09-WP02A.1-R1`  

---

## 1. Repository Diff Audit Summary

From [wp02a1_r1_diff_audit.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_diff_audit.json):
- **Tracked files before R1:** `1,022`
- **Tracked files after R1:** `1,025`
- **Authorized modified files:** `16`
- **Authorized new files:** `3`
- **Unexpected modified files:** `0`
- **Missing files:** `0`

---

## 2. Modified Files (16 Total)

| # | Path | Before SHA-256 (`Size`) | After SHA-256 (`Size`) | Snapshot File |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `backend/api/routes/generation.py` | `687c6c0451e7f7d3e66646e1c5d4f1b297ec7617d811551bebb86ddd21b4a819` (`14,378`) | `f07246af99eb8dd0bdd34b85a86bc0aae12350f05e73b150bcd669cf48d1f8dd` (`14,607`) | `snapshots/backend__api__routes__generation.py` |
| 2 | `backend/application/dto/generation_dto.py` | `0678468a3f5c8f93390321fcd5780e80be8bc1c8c119aa267dd5620c74fd4014` (`9,798`) | `325b0da5c06bcb483f3f7cf5ba439601e0cc50aeffec67f1e086ad7f9346ca1b` (`10,343`) | `snapshots/backend__application__dto__generation_dto.py` |
| 3 | `backend/application/integration/controlled_demo_llm_provider.py` | `338545ccb2294e2389a47785968b4e4adba4a3c551f3d63f3679b00d0a8e86273` (`14,139`) | `8c5ebd9e01c73633e465ccff509f5e26960be7eb6e20151e90fd77df90b79be5` (`15,231`) | `snapshots/backend__application__integration__controlled_demo_llm_provider.py` |
| 4 | `backend/application/integration/llm_runtime_factory.py` | `da43c9b24b6c01518ff82d0c23c2d190f348492855cda2662a505543ba0fdb5b` (`25,406`) | `8856de6344c01bc49c2fcb76860e90a53ec7fdd8231253027f1a6035ef7bc8a5` (`32,943`) | `snapshots/backend__application__integration__llm_runtime_factory.py` |
| 5 | `backend/application/research_trace/trace_builder.py` | `2ee34e4e9b49d5a763ef8eef28797aafd11245b8a39ec892e476fa320774d56c` (`27,683`) | `4edb7d3c20a7052476ec2a9cc6aad93c0e590bb8731ced141849cdd721feb2bc` (`29,252`) | `snapshots/backend__application__research_trace__trace_builder.py` |
| 6 | `backend/application/research_trace/trace_models.py` | `72c777980e413a68f17c6d4fc308f182ea4d01812d34f0dccff187ee02bd7525` (`14,212`) | `223de5af5776b6b385770e02c2bdad7aec2fdc5b25e9c018b3b42c4168cd600f` (`14,664`) | `snapshots/backend__application__research_trace__trace_models.py` |
| 7 | `backend/application/services/generation_workflow_service.py` | `d9ccd52d81f4854d4d3a163a3d778aedac2b3028807b57a671fe01be6fde9872` (`99,089`) | `19dd0d9ef3de97e92f33bc62c3be79cc3fcec55fc3deef5177b1ae8845de7372` (`104,429`) | `snapshots/backend__application__services__generation_workflow_service.py` |
| 8 | `backend/detection_spec/detection_spec_service.py` | `46f593cb0a5cf136f26dc2462e3829ea1a69d093fdf85d500d9d81281653e5a0` (`14,122`) | `06cffba4844e1305e5b2ce4c5fe97de5333f3c9f5267c36d2a40b760b2ecaa1c` (`14,208`) | `snapshots/backend__detection_spec__detection_spec_service.py` |
| 9 | `backend/detection_spec/gemini_provider.py` | `446d705b8e074c0a0db463d34d6c61d6b05020b833566cda5ca9ff0d93f0a8af` (`42,782`) | `da9a626b54982c7e6d01fbf7ce6b775bb960b203f5f3061952cf263df254bc1f` (`46,463`) | `snapshots/backend__detection_spec__gemini_provider.py` |
| 10 | `backend/detection_spec/llm_provider.py` | `2f7f66e8aef34ecfe36b4ec1073f98ce1a15aff6bffd0f47926ebcac3fe94e5d` (`9,661`) | `8d0729bc81074dcbe40ad216a3bfa66d65ff4b8489b169456129f3576b3e985c` (`11,884`) | `snapshots/backend__detection_spec__llm_provider.py` |
| 11 | `backend/detection_spec/openai_provider.py` | `d52f7990dd4ea41a77800a5fe43e37ff7686df69efed62e5c889c4138bd6c533` (`41,051`) | `4401f8494afee0dffe3f6a1c4e0013a2c670f841f90fa1344bf45f21b9cecc2f` (`44,111`) | `snapshots/backend__detection_spec__openai_provider.py` |
| 12 | `backend/detection_spec/provider_telemetry.py` | `59372ccdc630b1a587a65f9005a24e3f5584d4fe9ea64f3c00380e1f32b3f63d` (`8,911`) | `12497256226c26b01991fe2c452060ee92f19ddcbb9521bd7588ab6cd0f9d426` (`19,114`) | `snapshots/backend__detection_spec__provider_telemetry.py` |
| 13 | `frontend/src/services/researchEvidenceService.ts` | `ffd5252d180a44dbf678648723c2ca7eb6e4d743d4930bc1acae9bc87423657b` (`6,530`) | `2d285a7749b55ceb818f2cb92c6c479908853c99687741d193a3cc91169b60f4` (`9,265`) | `snapshots/frontend__src__services__researchEvidenceService.ts` |
| 14 | `frontend/src/types/system.ts` | `9a948c64f86f52777058ab6363682eb7e22e8f8d07f423e9c4c4f45bea7f28ff` (`953`) | `6f76ef5c81d41e6670041955981a42083271f4b53d32c37a8ecd59bad4904121` (`1,177`) | `snapshots/frontend__src__types__system.ts` |
| 15 | `tests/integration/test_wp02a1_workflow_and_api_provenance.py` | `52b712a3a94994b84e44c2656e5cbff68175a11ac9b2736878f6bc217ae031c1` (`18,973`) | `8bc29090b799803dbe5f55e29738a450d77e3b984494bc9e7736046ce5dcb987` (`19,312`) | `snapshots/tests__integration__test_wp02a1_workflow_and_api_provenance.py` |
| 16 | `tests/unit/test_wp02a1_provider_telemetry.py` | `628b09c098a320f0e85afe5333dc5b96dd525f746254b3cdc2d1689518099eb9` (`15,991`) | `e081af5a3e5746061fb5b42594756a5deacbb207edc1ecb6a1e4c4a9179a41d3` (`16,368`) | `snapshots/tests__unit__test_wp02a1_provider_telemetry.py` |

---

## 3. New Files (3 Total)

| # | Path | After SHA-256 (`Size`) | Snapshot File | Purpose |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `frontend/src/__tests__/wp02a1Readiness.spec.ts` | `a08e7a009b2ab17af7bcb2cd60f2f8d369ab562da58d1021af70cfa82cfcca74` (`4,524`) | `snapshots/frontend__src____tests____wp02a1Readiness.spec.ts` | Unit tests for readiness propagation, scope flag, and `UNKNOWN` defaults |
| 2 | `tests/integration/test_wp02a1_r1_integration.py` | `ea3edf130e29a32191dafa0f9a9b9ebd12ecf63c9b3190ce79f7ce28295de17f` (`6,432`) | `snapshots/tests__integration__test_wp02a1_r1_integration.py` | Workflow direct-injection gate & end-to-end reused secret exception redaction tests |
| 3 | `tests/unit/test_wp02a1_r1_corrections.py` | `a707258e83962d2a275557d9f0c2ff5025c0b5511ce60258a46163f7b4ad813a` (`18,185`) | `snapshots/tests__unit__test_wp02a1_r1_corrections.py` | Identity allowlist, transport origin, simulated loopback, independent fingerprint & concurrency tests |

---

## 4. `wp02a1_r1/` Deliverables Index

All R1 closure artifacts live under `docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/`:

### 4.1 Markdown Reports (7 Files)
1. [AW09_WP02A1_R1_IMPLEMENTATION_REPORT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/AW09_WP02A1_R1_IMPLEMENTATION_REPORT.md)
2. [AW09_WP02A1_R1_REVIEWER_FINDINGS_CLOSURE_MATRIX.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/AW09_WP02A1_R1_REVIEWER_FINDINGS_CLOSURE_MATRIX.md)
3. [AW09_WP02A1_R1_PROVIDER_AND_EXECUTION_PROVENANCE_CONTRACT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/AW09_WP02A1_R1_PROVIDER_AND_EXECUTION_PROVENANCE_CONTRACT.md)
4. [AW09_WP02A1_R1_VERIFICATION_REPORT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/AW09_WP02A1_R1_VERIFICATION_REPORT.md)
5. [AW09_WP02A1_R1_REGRESSION_AND_INTEGRITY_REPORT.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/AW09_WP02A1_R1_REGRESSION_AND_INTEGRITY_REPORT.md)
6. [AW09_WP02A1_R1_CHANGED_FILES_AND_EVIDENCE_INDEX.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/AW09_WP02A1_R1_CHANGED_FILES_AND_EVIDENCE_INDEX.md)
7. [AW09_WP02A1_R1_HANDOFF.md](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/AW09_WP02A1_R1_HANDOFF.md)

### 4.2 Machine-Readable Manifests, Results & Snapshots
- [wp02a1_r1_before_fingerprints.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_before_fingerprints.json)
- [wp02a1_r1_after_fingerprints.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_after_fingerprints.json)
- [wp02a1_r1_diff_audit.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_diff_audit.json)
- [wp02a1_r1_acceptance_criteria.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_acceptance_criteria.json)
- [wp02a1_r1_test_results.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_test_results.json)
- [wp02a1_r1_vitest_results.json](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_vitest_results.json)
- [wp02a1_r1_pytest_results.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_pytest_results.xml)
- [wp02a1_r1_regression_core.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_regression_core.xml)
- [wp02a1_r1_regression_env_isolated.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_regression_env_isolated.xml)
- [wp02a1_r1_regression_targeted.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_regression_targeted.xml)
- [wp02a1_r1_full_unit_api_app.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_full_unit_api_app.xml)
- [wp02a1_r1_full_integration.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_full_integration.xml)
- [wp02a1_r1_full_root_tests.xml](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a1_r1/wp02a1_r1_full_root_tests.xml)
- `snapshots/` (`19` post-edit source/test snapshots corresponding 1-for-1 to all modified and new files)
- `AW09_WP02A1_R1_REVIEW.zip` (consolidated self-contained review package containing all Markdown reports, manifests, XML/JSON test outputs, and snapshots under `wp02a1_r1/`)
