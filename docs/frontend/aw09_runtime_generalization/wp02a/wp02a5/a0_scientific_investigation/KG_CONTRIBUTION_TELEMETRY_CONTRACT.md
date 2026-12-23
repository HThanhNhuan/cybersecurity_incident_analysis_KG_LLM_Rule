# AW09-WP02A.5-A0 — Investigation E: KG Contribution Telemetry Contract (`kg_telemetry_v2`)

## 1. Existing Telemetry Defect (`GAP-KG-02`)

In `backend/application/services/generation_workflow_service.py:918-923`, `kg_contributed_to_fusion` is computed as:
```python
kg_contributed_to_fusion = bool(
    (kg_discovered_eids and len(kg_discovered_eids) > 0)
    or (kg_paths and len(kg_paths) > 0)
    or (kg_edges and len(kg_edges) > 0)
    or (kg_method_d_candidates and len(kg_method_d_candidates) > 0)
)
```
This conflates **graph execution with non-empty path traversal** (`kg_paths=4`, `kg_edges=5` in `P02`) with **actual KG evidence contribution**, reporting `kg_contributed_to_fusion = True` even when `kg_candidate_count = 0`, `SELECTED.kg = 0`, and `KG_TRIPLES_INJECTED = 0`.

## 2. Versioned Telemetry Contract (`kg_telemetry_v2`)

Preserve `kg_contributed_to_fusion` as-is for historical schema compatibility, and add explicit stage-separated fields:

| Stage / Dimension | Field Name | Semantics & Missing-Data Rule |
| :--- | :--- | :--- |
| 1. KG integration | `kg_integration_available` | `bool` (`RuntimeKnowledgeGraph` loaded & isolated) |
| 2. KG execution | `kg_execution_status` | `"EXECUTED" \| "SKIPPED_NO_SEEDS" \| "NOT_AVAILABLE"` |
| 3. Graph seed generation | `kg_seeds` | `{observed_entity_seeds, behavioral_inferred_seeds, flat_evidence_seeds}` (counts + IDs) |
| 4. Graph path discovery | `kg_paths_traversed_count` | `int` (non-zero does **not** imply candidate discovery or exposure) |
| 5. Candidate discovery | `kg_candidates_discovered` | `{kg_only_count, dual_origin_count}` (`0` when `kg_discovered_eids == []`) |
| 6. Candidate selection | `kg_candidates_selected` | `{kg_only_count, dual_origin_count, excluded_cutoff_count, disconnected_edges_count}` |
| 7. Context inclusion | `kg_context_included` | `{kg_only_count, dual_origin_count, graph_triples_included_count}` |
| 8. Prompt serialization | `kg_prompt_serialized` | `{kg_only_count, dual_origin_count, graph_triples_serialized_count}` |
| 9. Citation | `kg_cited_in_spec` | `{kg_only_count, dual_origin_count}` |
| 10. Claim verification | `kg_verified_in_spec` | `{kg_only_count, dual_origin_count}` (unique incremental KG benefit requires `kg_only_count > 0` or `dual_origin` path corroboration; `DUAL_ORIGIN` alone does not prove unique incremental KG benefit) |
| 11. Comparative effectiveness | `comparative_kg_effectiveness` | `"NOT_EVALUATED"` at single-run time; populated only by paired WP03 experiments |

## 3. Proposed Frontend Display Semantics (Design Only — No Frontend Edits)

- Display **"KG Executed (No Admitted Evidence)"** when `kg_execution_status == "EXECUTED"` and `kg_candidates_selected.kg_only_count == 0` and `graph_triples_serialized_count == 0`.
- Display **"KG-Assisted (Exposed / Verified)"** only when `kg_prompt_serialized.kg_only_count > 0` or `kg_verified_in_spec.kg_only_count > 0`, showing `KG_ONLY` separately from `DUAL_ORIGIN`.
- Display missing/unrecorded fields as `"NOT_RECORDED"` or `"NOT_EVALUATED"`, never inferred as `0` or `PASS`.
