# AW09-WP02A.5-A5.3-R1 — Context Budget & Adapter Contract

- **Count Budget:** `max_supporting_evidence = 10` (enforced identically across M2 and M3).
- **Token Budget:** `max_context_tokens = 2000`, estimated deterministically as `ceil(len(cleaned_text) / 4)` (`estimated_evidence_text_tokens`).
- **Serialized Context Cost:** `actual_serialized_context_tokens` is explicitly `null` (`None`) because A5.3-R1 stops at selection (`SELECTED`) and does not invoke downstream context construction or LLM serialization.
- **Adapter Contract:** Consumes `RetrievalResult` lists from `HybridRetrievalService`, A5.2-R2 dicts from `run_behavioral_linking_and_v2_traversal()`, `RuntimeKnowledgeGraph`, and optional `evidence_catalog`, without modifying frozen `EvidenceFusionService` or `JointCandidateReranker`.
