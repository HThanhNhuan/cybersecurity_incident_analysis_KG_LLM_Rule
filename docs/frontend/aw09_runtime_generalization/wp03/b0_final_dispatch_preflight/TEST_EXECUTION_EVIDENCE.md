# WP03-B0 Test Execution Evidence

## 1. 20-File Regression & WP03-B0 Preflight Pytest Suite

Command executed (`0` external LLM calls, `0` credential accesses, offline only, `NotificationTimeoutSeconds=120`):

```powershell
.\.venv\Scripts\python.exe -m pytest `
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
  backend/test_knowledge_graph.py `
  tests/test_kg_graph_validator.py `
  tests/integration/test_runtime_graph_loader.py `
  tests/integration/test_retrieval_runtime_loader.py `
  tests/test_evidence_fusion.py `
  tests/test_kg_adaptive_reranking.py `
  tests/unit/test_wp02a2_kg_fusion_and_context.py -q
```

- **Exit code:** `0`
- **Counts:** `203 passed`, `0` failed, `0` skipped
- **Duration:** `81.74s` (`0:01:21`)

## 2. Preflight Builder & Dry-Run Runner

- `$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/build_wp03_b0_preflight.py` -> `WP03_B0_PREFLIGHT_OK 10 22 57109bb8ced46ddae88a97c6fcde41c8bca7976c2010142305cdfc5fa53675e2` (exit code `0`)
- `$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_wp03_live_campaign.py` -> `WP03_CAMPAIGN_RUNNER_OK` (`mode="dry-run"`, `dispatched_count=0`, `records_processed=32`, exit code `0`)
