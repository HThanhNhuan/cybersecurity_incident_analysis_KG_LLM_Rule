# WP03-A-R1 Test Execution Evidence

## 1. 18-File Regression & WP03-A-R1 Pytest Suite

Command executed (`0` external LLM calls, `0` credential accesses, offline only, `NotificationTimeoutSeconds=120`):

```powershell
.\.venv\Scripts\python.exe -m pytest `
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
- **Counts:** `197 passed`, `0` failed, `0` skipped
- **Duration:** `81.01s` (`0:01:21`)

## 2. Repository-Local WP03-A-R1 Runner

Command executed (`PYTHONPATH=.`, `NotificationTimeoutSeconds=120`):

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_wp03_a_r1_readiness.py
```

- **Exit code:** `0` (`WP03_A_R1_OK`)
- **Summary:** `incidents=16`, `requests=32`, `m2_toks=56216`, `m3_toks=60433`, `same_prompt=4`, `changed_prompt=12`
