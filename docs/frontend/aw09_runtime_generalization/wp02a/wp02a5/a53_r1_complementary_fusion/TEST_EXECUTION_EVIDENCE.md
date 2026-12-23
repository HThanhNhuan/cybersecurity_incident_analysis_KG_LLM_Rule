# AW09-WP02A.5-A5.3-R1 — Test Execution Evidence

- **Command:**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a5_a53_r1_complementary_fusion.py tests/unit/test_wp02a5_a53_kg_aware_evidence_fusion.py tests/unit/test_wp02a5_a52_behavioral_entity_linking.py tests/unit/test_wp02a5_a51_kg_v2_projection.py backend/test_knowledge_graph.py tests/test_kg_graph_validator.py tests/integration/test_runtime_graph_loader.py tests/integration/test_retrieval_runtime_loader.py tests/test_evidence_fusion.py tests/test_kg_adaptive_reranking.py tests/unit/test_wp02a2_kg_fusion_and_context.py -q`
- **Exit Code:** `0`
- **Passed Count:** `139`
- **Failed Count:** `0`
- **Skipped Count:** `0`
- **Execution Duration:** `70.95s`
- **Warnings / Limitations:** Offline execution only; zero external LLM dispatches and zero credential accesses.

## M2 vs M3 Development Diagnostic Summary (`C6`–`C7`)

| Case | M2 Selected | M3 Selected | Introduced by M3 | Displaced by M3 | Rank Changes | Additional Knowledge Units |
|---|---:|---:|---:|---:|---:|---:|
| `DEV-EXPLICIT-01` | 10 | 10 | 4 | 4 | 4 | 9 |
| `DEV-NL-01` | 10 | 10 | 3 | 3 | 7 | 7 |
| `DEV-NONSTIX-01` | 6 | 8 | 2 | 0 | 6 | 3 |
| `P01` | 4 | 10 | 6 | 0 | 4 | 10 |
| `P02` | 10 | 10 | 0 | 0 | 0 | 0 |
| `DEV-AMBIG-01`..`DEV-INVALID-01` (6 controls) | 3–10 | 3–10 | 0 | 0 | 0 | 0 |
