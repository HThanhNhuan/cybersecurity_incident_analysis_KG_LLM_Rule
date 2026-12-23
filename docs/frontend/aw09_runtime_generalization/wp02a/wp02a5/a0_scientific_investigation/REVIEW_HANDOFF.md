# AW09-WP02A.5-A0 — Scientific Investigation & Design Review Handoff

- **STOP_GATE:** `AW09_WP02A5_A0_KG_GROUNDING_INVESTIGATION_READY_FOR_REVIEW`
- **LIVE_AUTHORIZATION:** `NOT_GRANTED`
- **IMPLEMENTATION_AUTHORIZATION:** `NOT_GRANTED`
- **CONTINUATION_BUDGET_USED:** `1/5` (`P02`)
- **CONTINUATION_BUDGET_REMAINING:** `4/5` (`P03`–`P06` `DEFERRED_NOT_AUTHORIZED`)

## Key Verified Findings

1. **Investigation A (`KG_STRUCTURAL_CONNECTIVITY_AUDIT.md`, `KG_SOURCE_RELATIONSHIP_TRACE.json`):**
   - Verified `15,418` on-disk nodes (`15,200` runtime after `218` `benchmark_ground_truth` isolation), `6,640` edges, `11,321` evidence nodes (`8,017` isolated = `70.8%`), `4,357 / 4,820` (`90.4%`) MITRE evidence isolated (`2,457 / 2,457` MITRE `detection` evidence isolated), and `10 / 10` `P02` selected evidence nodes isolated.
   - `T1041`, `T1665`, `T1071`, `TA0011`, `T1001`, `T1090.002` exist in `enterprise-attack.json` STIX and `evidence_catalog_cache.json`, but were excluded by `CanonicalEntityLoader(include_strong=False)` (`1,412 / 3,713`) and their STIX edges were dropped by `MITREAttackSTIXLoader` (`mitre_stix_loader.py:490`).
2. **Investigation B (`BEHAVIORAL_ENTITY_LINKING_DESIGN.md`):**
   - `TicketEnrichmentService.enrich()` (`ticket_enrichment_service.py:162-195`) links only `observables` and explicit `mitre_mapping`, yielding `0` seeds on behavioral narrative `TICKET-DS-003`. Designed 5-way separation (`OBSERVED_IOC` vs `BEHAVIORAL_INFERRED` / `CANDIDATE_ATTACK_CONCEPT`), ambiguity retention, and abstention.
3. **Investigation C (`KG_FUSION_SCORING_ANALYSIS.md`):**
   - Exact reproduction of `P01` `0acadc98...` (`0.295 = 0.000_ret + 0.125_graph + 0.170_src + 0.000_tkt`): `GRAPH_DISCOVERED` forfeits up to `0.40` (`w_retrieval`) due to `retrieval_rank = None`.
   - Compared Alternatives A, B, and C under equal budget $B = 10$; recommended **Alternative C (Quality-Gated Bounded Admission, $K_{\text{graph}} \le 3$, `0` mandatory KG quota)**.
4. **Investigation D (`PREDICATE_VALUE_GROUNDING_ROOT_CAUSE.md`):**
   - Pinpointed `detection_spec_validator.py:500-539`: for `DestinationIp`, `ev_type == "detection"` skips indicator-value mismatch checks and auto-passes `SUPPORTS_CLAIM` whenever `has_net_kw` matches (`"c2"`, `"network"`, `"traffic"`), accepting `'10.'` without value grounding. Designed 5-type value grounding policy.
5. **Investigation E & Roadmap (`KG_CONTRIBUTION_TELEMETRY_CONTRACT.md`, `DEVELOPMENT_EVALUATION_PROTOCOL.md`, `IMPLEMENTATION_ROADMAP.md`):**
   - Separated 11 telemetry stages (`kg_telemetry_v2`), defined dev-only evaluation coordinated with WP03, and sequenced `A5.1` -> `A5.2` -> `A5.3` -> `A5.4` -> `A5.5`.
