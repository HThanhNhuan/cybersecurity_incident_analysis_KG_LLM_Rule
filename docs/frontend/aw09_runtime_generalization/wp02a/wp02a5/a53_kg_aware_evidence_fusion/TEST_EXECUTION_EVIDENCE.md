# AW09-WP02A.5-A5.3 — Test Execution Evidence

- **Command:**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a5_a53_kg_aware_evidence_fusion.py tests/unit/test_wp02a5_a52_behavioral_entity_linking.py tests/unit/test_wp02a5_a51_kg_v2_projection.py backend/test_knowledge_graph.py tests/test_kg_graph_validator.py tests/integration/test_runtime_graph_loader.py tests/integration/test_retrieval_runtime_loader.py tests/test_evidence_fusion.py tests/test_kg_adaptive_reranking.py tests/unit/test_wp02a2_kg_fusion_and_context.py -q`
- **Exit Code:** `0`
- **Passed Count:** `132`
- **Failed Count:** `0`
- **Skipped Count:** `0`
- **Execution Duration:** `63.63s`
- **Warnings / Limitations:** Zero external LLM calls, zero credential accesses, offline execution only.

## A5.3 Controlled Unit Tests ([test_wp02a5_a53_kg_aware_evidence_fusion.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a5_a53_kg_aware_evidence_fusion.py))

1. `test_01_relevant_kg_only_evidence_qualifies_for_selection`
2. `test_02_irrelevant_kg_evidence_excluded`
3. `test_03_dual_origin_deduplication_and_flat_pool_vs_topk_boundary`
4. `test_04_incomplete_provenance_excluded`
5. `test_05_missing_actual_path_metadata_excluded`
6. `test_06_zero_hop_direct_observable_not_kg_exclusive`
7. `test_07_rejected_or_conflicted_seed_blocked`
8. `test_08_same_value_observable_type_role_collision_preserved`
9. `test_09_duplicate_and_redundant_kg_evidence_excluded`
10. `test_10_budget_exhaustion_count_and_tokens`
11. `test_11_all_kg_rejected_and_flat_only_fallback`
12. `test_12_determinism_and_no_downstream_overclaiming`
13. `test_13_runtime_evaluation_isolation_fails_closed`
