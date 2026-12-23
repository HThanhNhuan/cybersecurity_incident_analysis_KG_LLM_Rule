# Tier-2 STRONG Entity Linkage Ablation (Phase KG-4B / KG-4B.1)

This document records the design, trigger fairness decoupling, empirical evaluation, and scientific conclusions of the Tier-2 `STRONG` entity linkage ablation.

---

## 1. Experimental Motivation

In the Tier-1 deterministic baseline (Phases KG-1 through KG-4A), canonical entities classified under `STRONG_SEMANTIC` linkage (35 entities: 11 URLs, 24 domains) were excluded to maintain 100% deterministic edge precision.

Phase KG-4B and KG-4B.1 investigated whether incorporating these Tier-2 `STRONG` semantic entities into the runtime graph ($G_2$) could recover additional relevant evidence for complex detection queries without compromising precision or triggering candidate displacement.

---

## 2. Trigger Fairness & Decoupling (KG-4B.1)

In early KG-4B testing, a methodological coupling defect was discovered: the evaluation harness evaluated the adaptive trigger policy solely against the Tier-1 graph ($G_1$) and inherited that trigger decision when evaluating $G_2$.

Phase KG-4B.1 decoupled trigger evaluation:
- **Tier-1 Methods (B, C, D):** Evaluate trigger policy and seed connectivity strictly against $G_1$.
- **Tier-2 Methods (E, F):** Evaluate trigger policy and seed connectivity independently against $G_2$.
- **Diagnostic Logging:** Logs `trigger_changed_due_to_strong_connectivity` to explicitly flag instances where Tier-2 connectivity altered the expansion decision.
- **Synthetic Proof of Divergence:** Tested via `test_trigger_fairness_synthetic_graph_differing_triggers` in `tests/test_kg_strong_expansion.py`, proving that when seed connectivity differs between $G_1$ and $G_2$, triggers diverge independently.

---

## 3. Authoritative Ablation Results Table (Methods A through F)

Evaluated across the 10-query reference development set using runtime-safe inputs (`attack_ids=[]`, `canonical_ids=[]`):

| Method Identifier | Configuration | Precision@10 | Recall@10 | MRR | nDCG@10 | Complete Bundle Rate | Degraded Queries |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Method A** | `FLAT-RRF` (Flat Hybrid Baseline) | **0.2300** | **0.8000** | **0.8533** | **0.7777** | **0.6000** | **0** |
| **Method B** | `FIXED-KG-DET Tier-1` (Unranked Concatenation) | 0.2100 | 0.7833 | 0.8533 | 0.7617 | 0.6000 | 1 (`HOLDOUT-Q05`) |
| **Method C** | `ADAPTIVE-KG Tier-1` (Unranked Adaptive) | 0.2100 | 0.7833 | 0.8533 | 0.7617 | 0.6000 | 1 (`HOLDOUT-Q05`) |
| **Method D** | `ADAPTIVE-KG-RERANK Tier-1` (**FROZEN RUNTIME BASELINE**) | **0.2300** | **0.8000** | **0.8533** | **0.7777** | **0.6000** | **0** |
| **Method E** | `ADAPTIVE-KG Tier-1+STRONG` (Unranked Adaptive) | 0.2100 | 0.7833 | 0.8533 | 0.7617 | 0.6000 | 1 (`HOLDOUT-Q05`) |
| **Method F** | `ADAPTIVE-KG-RERANK Tier-1+STRONG` (Reranked Tier-2) | **0.2300** | **0.8000** | **0.8533** | **0.7777** | **0.6000** | **0** |

---

## 4. Key Scientific Findings & Architectural Decision

1. **Frozen Method D Baseline Preserved:** Method D matches flat retrieval metrics on the reference development set (Recall@10 = 0.8000, MRR = 0.8533) with zero candidate displacement across all queries.
2. **Method F Invariance on Reference Queries:** Method F produced identical results to Method D on the 10 reference queries. Because the reference queries target behavioral ATT&CK techniques rather than external network observables, the 35 activated `STRONG` entities (URLs and domains) did not introduce net new relevant links.
3. **Displacement Protection Confirmed:** Under joint candidate reranking, Method F introduced zero regressions (Q05 remained protected at 4/12 hits).
4. **Architectural Decision:** **`Method D: ADAPTIVE-KG-RERANK` (Tier-1 deterministic runtime graph) remains the authoritative frozen runtime baseline** for all downstream pipeline stages (Evidence Fusion, Security Ticket, and LLM Detection Specification). Tier-2 observable expansion is concluded and archived as a completed ablation.

---

## 5. Frozen Checkpoint

- **Head Commit:** [`aa35137`](file:///C:/CT502H/thesis-cti) (`test(kg): freeze KG-4B.1 fair-trigger comparison baseline`)
- **Branch:** `research/kg-4b-strong-ablation`
- **Regression Suite:** 126 tests passed (100% passing across 11 test modules).

---

## 6. Cross-References

- Adaptive Reranking Baseline: [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)
- Evidence Fusion Integration: [EVIDENCE_FUSION.md](file:///C:/CT502H/thesis-cti/docs/04_evidence_fusion/EVIDENCE_FUSION.md)
- Evaluation Design: [EXPERIMENT_DESIGN.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/EXPERIMENT_DESIGN.md)

