# AW09-WP02A.5-A0 — Investigation B: Behavioral Semantic Entity Linking Design

## 1. Current Limitation (`TicketEnrichmentService`)

In `backend/tickets/enrichment/ticket_enrichment_service.py:162-195`, `TicketEnrichmentService.enrich()` iterates strictly over `normalized_ticket.observables` (extracted technical IOCs) and explicit `mitre_mapping` (`Zero semantic text inference`). When a security ticket contains only a behavioral narrative (such as `P02` / `TICKET-DS-003`: `"Suspicious Outbound Network Connection to C2 IP"`), `observables_count = 0` yields `grounded_entities_count = 0` and `grounded_attacks_count = 0`.

## 2. Five-Way Separation of Ticket & Context Signals

| Signal Layer | Provenance Tag | Permitted Use | Prohibited Use |
| :--- | :--- | :--- | :--- |
| **Observed technical observables** | `OBSERVED_IOC` | Exact-match retrieval, canonical entity seed, concrete Sigma values | Never synthesized from narrative |
| **Explicit ATT&CK references** | `EXPLICIT_ATTACK_REF` | Direct `attack_technique` seed & tag grounding | N/A |
| **Inferred behavioral concepts** | `BEHAVIORAL_INFERRED` | Soft query/seed hints (e.g., `outbound network connection`, `C2`) | **Never** represented as observed IOCs or concrete detection values |
| **Candidate ATT&CK concepts** | `CANDIDATE_ATTACK_CONCEPT` | Ranked KG seeds (`strategy:DET*`, `attack_technique`, `attack_tactic`) with confidence & text span | **Never** auto-promoted to verified claims without evidence support |
| **Reference knowledge from KG** | `KG_REFERENCE` | Structural context (`HAS_ANALYTIC`, `DETECTS`, log source/schema hints) | **Never** treated as an incident-observed IP/domain/hash/path |

## 3. Reusing Existing Components (Zero New Models / External Services)

- **Candidate Generation:** Reuse existing `HybridRetrievalService` (BM25 + dense embeddings) over `mitre_attack` `reference_knowledge` records (`attack_technique`, `detection_strategy`, `analytic`) and `CanonicalEntityNode` names/aliases/descriptions (`RuntimeKnowledgeGraph`).
- **Candidate Ranking & Confidence:** Combine normalized BM25/dense similarity with exact lexical phrase overlap against canonical `name`/`aliases`; emit bounded `linking_confidence in [0.0, 1.0]` with exact `source_text_span` (`start`, `end`, `matched_text`) on the ticket.
- **Ambiguity Handling:** Retain top-$k$ ($k \le 3$) competing candidate concepts when score margin $\Delta < 0.08$ (`status = "AMBIGUOUS_CANDIDATES"`), passing them as soft graph seeds rather than committing a single technique.
- **Abstention Conditions (`status = "ABSTAINED_INSUFFICIENT_SIGNAL"`):** Abstain from graph seeding when ticket narrative lacks security-relevant behavioral tokens, top candidate score $< \tau_{\text{link}}$ (e.g., `0.45`), or ticket is benign/administrative.
- **Graph Seed Eligibility:** Only candidates with `linking_confidence >= tau_link` and valid `node_id` in `RuntimeKnowledgeGraph` enter `GraphExpansionService.expand(seed_node_ids=...)`, tagged `seed_origin = "BEHAVIORAL_INFERRED"`.

## 4. Concrete Linking Scenarios

1. **Correct linking (`TICKET-DS-003`):** Narrative `"outbound command-and-control connection to malicious C2 infrastructure"` -> `BEHAVIORAL_INFERRED` concepts (`outbound_network_connection`, `c2_communication`) -> `CANDIDATE_ATTACK_CONCEPT` (`TA0011`, `T1071`, `DET0053`) -> seeds KG; **0** synthetic IPs authorized.
2. **Ambiguous linking:** `"Suspicious script execution followed by archive creation"` -> multiple candidates (`T1059` vs `T1560`) with $\Delta < 0.08$ -> `AMBIGUOUS_CANDIDATES`, both seeded with explicit ambiguity flag.
3. **Unrelated linking prevented:** `P02` flat rank #41/`#43` `T1070.005` (Network Share Connection Removal, `TA0005`) fails behavioral span alignment to `"outbound C2"`, so it is **not** admitted as a behavioral seed.
4. **Insufficient-evidence abstention:** `"User reported slow laptop after Windows update"` -> score $< \tau_{\text{link}}$ -> `ABSTAINED_INSUFFICIENT_SIGNAL`, `seed_node_ids = []`.
