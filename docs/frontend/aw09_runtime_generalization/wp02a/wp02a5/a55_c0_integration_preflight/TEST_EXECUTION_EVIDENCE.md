# A5.5-C0 Test Execution Evidence

## 1. Historical A5.4-R1 Records Preserved (Unmodified)

- `a54_r1_final_grounding_correctness/TEST_EXECUTION_EVIDENCE.md`: 14-file suite (`167 passed` in `74.67s`, pre-packaging run).
- A5.4-R1 final post-packaging verification run: 14-file suite (`167 passed` in `76.66s`, `0` failed, `0` skipped, exit code `0`).

## 2. A5.5-C0 15-File Regression + Targeted C0 Suite

Command executed (`0` external LLM calls, `0` credential accesses, offline only, `NotificationTimeoutSeconds=120`):

```powershell
.\.venv\Scripts\python.exe -m pytest `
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
- **Counts:** `184 passed`, `0` failed, `0` skipped
- **Duration:** `81.70s` (`0:01:21`)
- **Warnings:** None reported in `-q` summary

## 3. A5.5-C0 Diagnostic Runner

Command executed (`PYTHONPATH=.`, `NotificationTimeoutSeconds=120`):

```powershell
$env:PYTHONPATH = "."; .\.venv\Scripts\python.exe C:\Users\Legion\.gemini\antigravity\brain\b67577f0-d74c-4cc3-94aa-912e344aa9cc\scratch\run_a55_c0_diagnostics.py
```

- **Exit code:** `0` (`A55_C0_DIAGNOSTICS_OK`)
- **Outputs:** `A55_C0_POSTGEN_COUNTEREXAMPLE_TRACE.json`, `A55_C0_M2_M3_ISOLATION_TRACE.json`, `A55_C0_LINEAGE_AND_CANONICAL_EVIDENCE_TRACE.json`, `A55_C0_DEV_NEG_01_RECONCILIATION.json`
