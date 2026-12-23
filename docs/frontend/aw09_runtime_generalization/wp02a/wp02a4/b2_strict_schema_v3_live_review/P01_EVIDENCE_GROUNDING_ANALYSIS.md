# P01 Evidence Grounding & KG Exposure Analysis (`29280990-997a-4756-85dd-c22045df030b`)

## 1. KG Exposure Funnel (Observed from `KG_COMPLETED`, `DRAFT_GENERATED`, `SPEC_VERIFIED`)

| Funnel Stage | Observed Count / IDs | Details |
| :--- | :--- | :--- |
| **Discovered (KG Expansion)** | `seed_ids`: `50`; `candidate_node_ids`: `1` (`0acadc98-adb2-5cfb-a2f1-358a9b2b4b58`); `kg_path_count`: `14`; `kg_edge_count`: `22` | `KG_COMPLETED.path_explanations` discovered `T1059.001` via `b63d6735-d1f0-55de-b1c5-114b4be46366`, `f4e026af-fb00-5b3f-9406-0db3941dbbf9`, and `0acadc98-adb2-5cfb-a2f1-358a9b2b4b58`. |
| **Selected (Context Bundle)** | `10` `FLAT_ONLY` evidence IDs; `0` `KG_ONLY` | All 10 selected items are `EvidenceType.DETECTION` analytics (`AN0360`, `AN0488`, `AN1428`, `AN0767`, `AN0430`, `AN2029`, `AN1108`, `AN0302`, `AN0183`, `AN0436`). |
| **Included (KG Triples)** | `0` triples (`excluded_graph_items`: `DISCONNECTED_GRAPH_EDGE` / `DISCONNECTED_OR_INCOMPLETE_PATH`) | Discovered `T1059.001` edges were excluded as disconnected from the selected bundle. |
| **Serialized (Prompt)** | `10` `FLAT_ONLY` items (`prompt_exposure_verification == "VERIFIED"`); `0` KG triples (`KG_TRIPLES_INJECTED = 0`) | `grounded_attacks = []`, `ticket.attack_references = []`, `detection_context.attack_techniques = []`. |
| **Cited (LLM Draft)** | `4` `FLAT_ONLY` IDs (`17b40ce1...`, `112171c3...`, `0ca6fbbe...`, `90e61e9a...`) | Cited across `log_source`, `sel_image`, `sel_nop`, `sel_whidden`, and `attack_techniques[0]` (`T1059.001`). |
| **Verified (Stage 9)** | `0` (`verified_evidence_ids = []`) | `4` claims accepted (`log_source`, `sel_image`, `sel_nop`, `sel_whidden`), `1` claim rejected (`attack_technique:T1059.001`). |
