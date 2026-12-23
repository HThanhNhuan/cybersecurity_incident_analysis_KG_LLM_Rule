# AW09-WP02A.5-A0 — Development-Only Evaluation Protocol

## 1. Dataset Partitioning & Anti-Leakage Rules

- **Historical Evidence:** APP-4.4D frozen artifacts & APP-4.4C-SUP V1–V3 baselines (immutable, never altered or re-labeled).
- **Diagnostic Development Cases:** `P01` (`TICKET-LIVE-E2E-005`) and `P02` (`TICKET-DS-003`) — **diagnostic only**, never promoted to held-out evaluation, and never used as sole optimization targets.
- **Pilot Cases:** Remaining `P03`–`P06` and `N01` (`DEFERRED_NOT_AUTHORIZED`).
- **Development Benchmark Suite (Offline, Zero Live LLM Calls):** Synthetic + curated dev cases spanning:
  1. Behavioral narratives without IOCs (C2, lateral movement, persistence, credential access).
  2. Explicit IOC cases (IPs, hashes, domains, file paths, command lines).
  3. Ambiguous multi-technique narratives.
  4. Benign / administrative operational tickets (expected abstention).
  5. Insufficient-evidence / vague tickets (expected abstention).

## 2. Quantitative Evaluation Measures

1. **Evidence-to-Graph Connectivity:** Fraction of `EVIDENCE` nodes (especially `mitre_attack` `detection` & `attack_mapping`) with $\ge 1$ authoritative edge.
2. **Semantic Linking Accuracy:** Precision@k / Recall@k of `CANDIDATE_ATTACK_CONCEPT` against independent gold concept labels + abstention rate on benign/insufficient cases.
3. **Candidate Relevance & KG Marginal Retrieval:** Fraction of `GRAPH_DISCOVERED` (`KG_ONLY`) candidates judged relevant by independent rubric.
4. **Selected & Serialized KG Exposure:** `kg_candidates_selected.kg_only_count` and `graph_triples_serialized_count`.
5. **Verified KG Claim Support:** `kg_verified_in_spec.kg_only_count` and distinct claim-attribution count.
6. **Unsupported Predicate Acceptance Rate:** Fraction of ungrounded literal values (like `'10.'`) accepted by C10 (target: `0%`).
7. **Correct Abstention Rate:** Abstention on benign/insufficient-evidence tickets without inventing IOCs.
8. **Context Budget Utilization:** Total admitted evidence count ($\le B = 10$) and token budget compliance.

## 3. Coordination with WP03 (Paired KG vs No-KG Evaluation)

- When WP03 is authorized later, paired KG-assisted vs No-KG runs MUST:
  - Keep identical model, prompt version, schema, temperature, total evidence budget ($B = 10$), and context token budget.
  - Use independently established relevance and grounding labels (never post-hoc labels).
  - Report **all** assigned cases in primary metrics (no filtering to KG-exposed subsets in primary reporting; KG-exposed subsets reported only as secondary analysis).
  - Never treat KG exposure as proof of detection effectiveness.
