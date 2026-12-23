# AW09-WP02A.4-B2 — P02 KG Non-Contribution Root Cause Analysis

## 1. Five-Layer Distinction

1. **KG Integration:** Present (`assigned_architecture = KG_ASSISTED`, `prospective_quarantine_status = RUNTIME_PROJECTED_ISOLATED_GRAPH`, `218` benchmark-GT evidence nodes isolated out of the in-memory `RuntimeKnowledgeGraph`).
2. **KG Runtime Execution:** Executed (`KG_COMPLETED`: `kg_expanded = true`, `kg_mode = "EXECUTED"`, `bounded_hop_depth = 2`, `kg_path_count = 4`, `kg_edge_count = 5`). Note that `kg_contributed_to_fusion = true` in `generation_workflow_service.py:918-923` was set solely because `kg_paths` (`4`) and `kg_edges` (`5`) were non-empty, even though `kg_candidate_count = 0` and `discovered_evidence_ids = []`.
3. **KG Evidence Exposure:** Zero (`0` `KG_ONLY` and `0` `DUAL_ORIGIN` items across `DISCOVERED`, `SELECTED`, `INCLUDED`, `SERIALIZED`; `KG_TRIPLES_INJECTED = 0`).
4. **Verified KG Contribution:** Zero (`0` `KG_ONLY` and `0` `DUAL_ORIGIN` items in `CITED` and `VERIFIED`; all `4` cited and `3` verified items were `FLAT_ONLY`).
5. **Comparative KG Effectiveness:** `NOT_VERIFIABLE` from this single case; requires the separate paired KG-assisted vs No-KG experimental workstream.

## 2. Persisted Root-Cause Chain (`continuation_P02.db`)

1. **Zero Technical Observables Extracted (`TICKET_INGESTED`):**
   - `observables_count = 0`, `observable_types = []`, warning: `"Ticket contains behavioral security narrative but no technical network/file observables were extracted."`
2. **Zero Entity-Linking & ATT&CK Grounding (`ENRICHMENT_COMPLETED`):**
   - `grounded_evidence_count = 0`, `grounded_entities_count = 0`, `grounded_attacks_count = 0`, `canonical_entity_ids = []`, `attack_technique_ids = []`.
   - Query was behavioral text only: `"Adversary establishes outbound command-and-control connection to malicious C2 infrastructure."`
3. **Graph Expansion Seeded Only From Flat Retrieval & Excluded Below Cutoff (`KG_COMPLETED` + `graph_triple_lineage`):**
   - Because enrichment produced `0` entity seeds, `KG_COMPLETED` seeded only from the `50` `FLAT_ONLY` evidence IDs.
   - Only `2` flat seeds (`27b73788-d57f-59a5-b8fb-63a235825a1d` and `9ca6c853-4d34-5b50-9d86-7213d8e4b077`) had traversed edges in the isolated `RuntimeKnowledgeGraph` (`5` edges around `T1070.005` -> `T1070` / `TA0005` / `DET0103` — unrelated to C2 `T1041`/`T1665`).
   - Both seed items fell `BELOW_FUSION_BUDGET_CUTOFF` (outside the top-10 `SELECTED` evidence items), and all `5` traversed edges were excluded at `SELECTED` with `reason_code = "DISCONNECTED_OR_INCOMPLETE_PATH"`.
4. **No `DUAL_ORIGIN` Representation:** `DUAL_ORIGIN` was `[]` at every stage (`DISCOVERED` through `VERIFIED`).

## 3. Conclusion

- Zero KG contribution on `P02` reflects **incident input characteristics + graph/entity-linking coverage** for behavioral narrative `TICKET-DS-003` (`0` technical observables, `0` linked canonical entities, and `0` graph edges on the top-10 C2 flat evidence items), **not** disabled KG execution.
- Relevant relational paths linking C2 detection strategies (`DET0053`, `AN0922`) to `T1041`/`T1665` and `network_connection` fields (`DestinationIp`, `DestinationPort`) were not surfaced through the isolated graph for this incident.
