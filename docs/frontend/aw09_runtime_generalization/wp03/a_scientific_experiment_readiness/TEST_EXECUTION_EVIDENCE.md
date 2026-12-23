# WP03-A Test Execution Evidence

## 1. 17-File Regression & WP03-A Readiness Pytest Suite

Command executed (`0` external LLM calls, `0` credential accesses, offline only, `NotificationTimeoutSeconds=120`):

```powershell
.\.venv\Scripts\python.exe -m pytest `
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
- **Counts:** `193 passed`, `0` failed, `0` skipped
- **Duration:** `80.23s` (`0:01:20`)

## 2. Repository-Local WP03-A Readiness Runner

Command executed (`PYTHONPATH=.`, `NotificationTimeoutSeconds=120`):

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_wp03_a_readiness.py
```

- **Exit code:** `0` (`WP03_A_READINESS_RUNNER_OK`)
- **Summary:** `dev_totals={"m2_sel": 87, "m3_sel": 88, "m2_adm": 87, "m3_adm": 88, "m2_prm": 87, "m3_prm": 88, "disc": 37, "kg_rel": 11, "dual": 9, "kg_only": 2}`, `eligible_heldout=16`, `planned_requests=32`, `est_input_tokens=120435`
