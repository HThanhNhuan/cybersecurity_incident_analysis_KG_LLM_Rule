# A5.5 Test Execution Evidence

## 1. 16-File Regression & A5.5 Integrated Pytest Suite

Command executed (`0` external LLM calls, `0` credential accesses, offline only, `NotificationTimeoutSeconds=120`):

```powershell
.\.venv\Scripts\python.exe -m pytest `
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
- **Counts:** `189 passed`, `0` failed, `0` skipped
- **Duration:** `76.25s` (`0:01:16`)
- **Warnings:** None reported in `-q` summary

## 2. Repository-Local Integrated Offline Runner

Command executed (`PYTHONPATH=.`, `NotificationTimeoutSeconds=120`):

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe scripts/run_a55_integrated_offline_evaluation.py
```

- **Exit code:** `0` (`A55_INTEGRATED_DIAGNOSTICS_OK`)
- **Totals:** `m2_selected=87`, `m3_selected=88`, `m2_admitted=87`, `m3_admitted=88`, `m2_context_included=87`, `m3_context_included=88`, `m2_prompt_included=87`, `m3_prompt_included=88`, `graph_discovered=37`, `relational_contributions=11` (`9` dual-origin, `2` KG-only).
