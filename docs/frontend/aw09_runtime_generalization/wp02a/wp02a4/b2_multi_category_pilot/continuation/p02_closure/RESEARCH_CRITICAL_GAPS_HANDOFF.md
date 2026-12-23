# AW09-WP02A.4-B2 — Research-Critical Gaps Handoff

> **Target Next Workstream:** `KG_CONTRIBUTION_AND_GROUNDING_INVESTIGATION` (not yet authorized; do not initiate without explicit approval).

## GAP-KG-01 — Actual KG Contribution (`ZERO` on `P02`)

- **Observed `P02` Lineage (`7cedcb74-cd57-4a48-b8e7-b9a97ef267b2`, `TICKET-DS-003`):**
  - `TICKET_INGESTED`: `observables_count = 0`, `observable_types = []` (behavioral narrative without extracted technical IOCs).
  - `ENRICHMENT_COMPLETED` (`backend/tickets/enrichment/ticket_enrichment_service.py:162-195`): `grounded_evidence_count = 0`, `grounded_entities_count = 0`, `grounded_attacks_count = 0`, `canonical_entity_ids = []`, `attack_technique_ids = []`.
  - `KG_COMPLETED` (`backend/application/services/generation_workflow_service.py:721-752, 918-946`): `kg_expanded = true`, `kg_mode = "EXECUTED"`, `bounded_hop_depth = 2`, `seed_ids = 50` flat evidence IDs, `kg_candidate_count = 0`, `kg_path_count = 4`, `kg_edge_count = 5` (seeded only by rank #41/#43 flat items `27b73788-d57f-59a5-b8fb-63a235825a1d` and `9ca6c853-4d34-5b50-9d86-7213d8e4b077` around `entity:attack_technique:T1070.005`, `entity:attack_technique:T1070`, `entity:attack_tactic:TA0005`, `strategy:DET0103`).
  - `evidence_lineage`: `DISCOVERED (50 flat / 0 KG / 0 DUAL_ORIGIN)`, `SELECTED (10 flat / 0 KG / 0 DUAL_ORIGIN)`, `INCLUDED (10 flat / 0 KG / 0 DUAL_ORIGIN)`, `SERIALIZED (10 flat / 0 KG / 0 DUAL_ORIGIN)`, `CITED (4 flat / 0 KG / 0 DUAL_ORIGIN)`, `VERIFIED (3 flat / 0 KG / 0 DUAL_ORIGIN)`.
  - `graph_triple_lineage`: All `5` traversed edges excluded at `SELECTED` with `reason_code = "DISCONNECTED_OR_INCOMPLETE_PATH"` (`backend/fusion/evidence_fusion_service.py:775-788`); `KG_TRIPLES_INJECTED = 0`.
  - Runtime graph coverage audit (`outputs/kg_v1_runtime/`): `8,017 / 11,321` (`70.8%`) `EVIDENCE` nodes are isolated (`0` edges), including `10 / 10` `SELECTED` evidence items of `P02`, and `T1041` / `T1665` / `TA0011` are absent from `RuntimeKnowledgeGraph`.

## GAP-KG-02 — KG Contribution Telemetry Semantics

- In `backend/application/services/generation_workflow_service.py:918-923`, `kg_contributed_to_fusion` was persisted as `true` solely because `kg_paths` (`4`) and `kg_edges` (`5`) were non-empty, despite `kg_candidate_count = 0`, `KG_ONLY = []`, `DUAL_ORIGIN = []`, and `KG_TRIPLES_INJECTED = 0`.
- Future work must cleanly separate five distinct concepts without conflating them:
  1. **KG integration** (architecture & graph projection availability)
  2. **KG runtime execution** (`kg_expanded`, `kg_mode = "EXECUTED"`)
  3. **KG candidate / triple exposure** (non-zero `KG_ONLY` / `DUAL_ORIGIN` / serialized triples in prompt)
  4. **Verified KG contribution** (cited & verified `KG_ONLY` / `DUAL_ORIGIN` in specification)
  5. **Comparative KG effectiveness** (paired KG-assisted vs No-KG evaluation)

## GAP-SEM-01 — Predicate Value Grounding (`DestinationIp|contains: '10.'`)

- The persisted `P02` rule (`305e6d80-4240-4b45-b283-a660b7d41f76`) contains `DestinationIp|contains: '10.'` (`P02_GENERATED_SIGMA_RULE.yml`), which is syntactically valid and accepted by the semantic validator (`SPEC_VERIFIED`, citing `850021ee-995f-553b-ba1f-f9743381e122` / `DET0053`, `context: ""`).
- However, `TICKET-DS-003` had `0` extracted IP observables and the cited evidence contains no `'10.'` value, yielding an overbroad predicate (`OVERBROAD / LOW_SPECIFICITY`) that matches ordinary `10.0.0.0/8` private-network traffic.
- Preserved as `UNRESOLVED` for separate source-level investigation of predicate value grounding in the next research workstream (exact validator defect not assumed or pre-judged; validator/prompts/rules unmodified).
