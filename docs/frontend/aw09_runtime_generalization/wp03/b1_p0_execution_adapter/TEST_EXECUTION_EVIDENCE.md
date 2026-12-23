# AW09-WP03-B1-P0 — Test Execution Evidence

## 1. Artifact & Trace Generation

**Command:**
```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe scripts/build_wp03_b1_p0_artifacts.py
```

**Result:**
- Exit code: `0`
- Output: `WP03_B1_P0_ARTIFACTS_OK`
- Generated:
  - `WP03_B1_P0_FINAL_INPUT_RECONCILIATION.json`
  - `WP03_B1_P0_FINAL_CAMPAIGN_MANIFEST.json`
  - `WP03_B1_P0_MOCK_EXECUTION_TRACE.json`
  - `WP03_B1_P0_TIMEOUT_AND_RESUME_TRACE.json`

## 2. 21-File Regression Pytest Suite

**Command:**
```powershell
$env:PYTHONPATH = "."
.\.venv\Scripts\python.exe -m pytest `
  tests/unit/test_wp03_b1_p0_execution_adapter.py `
  tests/unit/test_wp03_b0_final_dispatch_preflight.py `
  tests/unit/test_wp03_a_gt_human_adjudication.py `
  tests/unit/test_wp03_a_r1_dataset_integrity_and_freeze.py `
  tests/unit/test_wp03_a_scientific_experiment_readiness.py `
  tests/unit/test_wp02a5_a55_integrated_offline_evaluation.py `
  tests/unit/test_wp02a5_a55_c0_integration_preflight.py `
  tests/unit/test_wp02a5_a54_r1_final_grounding_correctness.py `
  tests/unit/test_wp02a5_a54_typed_predicate_grounding.py `
  tests/unit/test_wp02a5_a53_r2_final_fusion_acceptance.py `
  tests/unit/test_wp02a5_a53_r1_complementary_fusion.py `
  tests/unit/test_wp02a5_a53_kg_aware_evidence_fusion.py `
  tests/unit/test_wp02a5_a52_behavioral_entity_linking.py `
  tests/unit/test_wp02a5_a51_kg_v2_projection.py `
  tests/unit/test_wp02a2_kg_fusion_and_context.py `
  tests/unit/test_wp02a2_prompt_exposure_verifier.py `
  tests/unit/test_wp02a3_grounding_and_observables.py `
  tests/unit/test_wp02a3_runtime_safe_projection.py `
  tests/unit/test_wp02a4_b1_groq_and_transport.py `
  tests/unit/test_wp02a4_b2_groq_error_observability.py `
  tests/unit/test_wp02a4_b2_quota_aware_continuation.py -q
```

**Observed Output:**
```text
........................................................................ [ 34%]
........................................................................ [ 69%]
..............................................................           [100%]
206 passed in 326.80s (0:05:26)
```

- **Total Passed:** `206`
- **Failed:** `0`
- **Skipped:** `0`
- **External LLM Dispatches:** `0`
- **Credential Accesses:** `0`
