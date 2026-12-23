# AW09-WP02A.5-A5.2-R2 — Test Execution Evidence

- **Command:**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a5_a52_behavioral_entity_linking.py tests/unit/test_wp02a5_a51_kg_v2_projection.py backend/test_knowledge_graph.py tests/test_kg_graph_validator.py tests/integration/test_runtime_graph_loader.py tests/integration/test_retrieval_runtime_loader.py -q`
- **Exit Code:** `0`
- **Passed Count:** `63`
- **Failed Count:** `0`
- **Skipped Count:** `0`
- **Execution Duration:** `60.43s`
- **Warnings / Limitations:** None observed in pytest output; all tests ran offline with zero external LLM calls and zero credential accesses.

## Targeted R2 Tests Added (`test_21`–`test_27`)

- `test_21_r2_f01_numeric_sentence_boundary_and_raw_text_field_label`: verifies 2-span split on `"Observed T1059.001. Correction: no execution occurred."`, conflict abstention on `"Observed execution of T1059.001. Correction: no T1059.001 execution occurred."`, and `source_field == "raw_text"` provenance when `description` is `None`.
- `test_22_r2_f02_analyst_search_documentation_and_reference_only_rejected`: verifies `"The analyst executed a search for PowerShell documentation."` is rejected, `"Reference: T1059.001 in MITRE ATT&CK documentation."` is preserved as `EXPLICIT_ATTACK_REFERENCE` without promotion, `telemetry_compatibility` defaults to `"UNKNOWN"`, and explicit `telemetry_compatibility=False` rejects.
- `test_23_r2_f03_observable_seed_bypass_closed_with_matching_graph_evidence`: uses a controlled `RuntimeKnowledgeGraph` with matching `EvidenceNode` (`ev-ioc-1`) and `RuntimeEvidenceIndex` to prove ungrounded, `SOURCE_CONTEXT`, conflicting repeated, and boundary-mismatched (`10.0.0.1` vs `10.0.0.10`) observables are blocked from traversal even when `TicketEnrichmentService.enrich()` returns `ev-ioc-1`, while valid observed `INDICATOR` observables enter traversal.
- `test_24_r2_f03_enriched_ticket_prohibited_key_fails_closed`: verifies nested prohibited evaluation keys on `enriched_ticket` raise `ValueError` before traversal.
- `test_25_r2_f04_actual_traversal_reconciliation_all_records_verified`: asserts start-node, discovered-evidence, edge-set, direction, scope, and connectivity consistency across **all** records in `actual_evidence_paths` for `DEV-EXPLICIT-01` and `DEV-NL-01`.
- `test_26_r2_f04_missing_seeds_multiple_seeds_observable_only_and_excluded_reachable`: verifies multiple seeds, tier-excluded reachable evidence excluded from `actual_evidence_paths`, missing seeds (`ALL_ELIGIBLE_SEEDS_MISSING_FROM_KG_V2`), and `INCOMPLETE` (`contribution_eligible=False`) marking when expansion metadata is absent.
- `test_27_f03_recompute_and_compare_stix_record_hash`: loads `enterprise-attack.json`, verifies active status and external ID `T1059.001`, and recomputes `_compute_record_hash(obj) == authoritative_stix_provenance["source_record_hash"]`.
