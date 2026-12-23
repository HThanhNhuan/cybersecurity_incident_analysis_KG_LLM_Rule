# AW09-WP02A.5-A5.2-R1 — Test Execution Evidence

- **Command:**
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_wp02a5_a52_behavioral_entity_linking.py tests/unit/test_wp02a5_a51_kg_v2_projection.py backend/test_knowledge_graph.py tests/test_kg_graph_validator.py tests/integration/test_runtime_graph_loader.py tests/integration/test_retrieval_runtime_loader.py -q`
- **Result:** `56 passed in 49.62s` (exit code `0`, zero failures, zero skipped).
- **Test File:** [test_wp02a5_a52_behavioral_entity_linking.py](file:///c:/CT502H/thesis-cti/tests/unit/test_wp02a5_a52_behavioral_entity_linking.py) (`test_01`–`test_20`).
  - `test_01`–`test_11`: Baseline A5.2 behavioral linking, abstention, revoked/deprecated STIX rejection, tool alias matching, and evaluation-leakage rejection.
  - `test_12`: F01 dotted identifiers, leading/trailing whitespace, newlines, separate `title`/`description` offsets.
  - `test_13`: F02 entity mention/inventory vs observed execution and `OBSERVED_ENTITY_IDENTITY` provenance tier.
  - `test_14`: F03 authoritative STIX provenance (`source_record_id`, `source_file`, SHA-256 `source_record_hash`) on all ATT&CK candidates.
  - `test_15`: F04 platform incompatibility (`platform_compatibility is False`) and `"UNKNOWN"` telemetry handling.
  - `test_16`: F05 cross-span contradiction abstention (`CONFLICTING_OBSERVATION_ABSTAINED`) and negated + distinct positive handling.
  - `test_17`: F05 `ENRICHED_TICKET_ID_MISMATCH` and ungrounded IOC/observable span rejection (`IOC_NOT_GROUNDED_IN_TICKET_SPANS`).
  - `test_18`: F05 nested prohibited evaluation key rejection.
  - `test_19`: F06 resolved vs missing seed separation and bounded KG V2 evidence path lineage (`edge_ids`, `relation_types`, `graph_scopes`).
  - `test_20`: F06 empty/abstained traversal reason (`NO_ACCEPTED_BEHAVIORAL_OR_OBSERVABLE_SEEDS`).
