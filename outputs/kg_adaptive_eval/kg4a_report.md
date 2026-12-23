# Phase KG-4A: Adaptive Tier-1 Graph Expansion & Joint Candidate Reranking Report

**Project:** Automated Cyber Threat Intelligence Extraction, Entity Resolution, and Hybrid Evidence Retrieval for Detection Engineering (`thesis-cti`)  
**Execution Date:** October 13, 2026  
**Workspace:** `C:\CT502H\thesis-cti`  
**Experimental Framework:** Staged Comparative Evaluation on 10-Query Human-Adjudicated Benchmark  

---

## 1. Executive Summary & Core Findings

In Phase KG-EVAL-1.1 and KG-3.3, fixed deterministic Knowledge Graph expansion (Method B: KG-DET) demonstrated an intrinsic structural limitation: unconditional insertion of graph-expanded items ahead of flat retrieval candidates displaced relevant flat candidates at ranks 4–10, resulting in a net recall reduction on HOLDOUT-Q05 (Recall fell from 0.3333 to 0.1667).

Phase KG-4A introduces and evaluates **Adaptive Tier-1 Graph Expansion & Joint Candidate Reranking**:
1. **Adaptive Trigger Policy:** Selectively triggers graph expansion using explainable runtime-safe signals (query token density, exact IOC dominance, seed graph connectivity).
2. **Graph Candidate Scorer:** Evaluates candidate evidence using query similarity, originating seed authority, path hop penalties, and pre-declared Tier-1 relation priors.
3. **Joint Candidate Reranker:** Unifies flat and graph candidate pools, scores candidates on a common normalized scale, and applies fair ranking before budget truncation.

### Key Empirical Results:
- **Method A (FLAT-RRF):** Recall@10 = 0.8000, Precision@10 = 0.2300, MRR = 0.8533, nDCG@10 = 0.7777
- **Method B (FIXED-KG-DET):** Recall@10 = 0.7833, Precision@10 = 0.2100, MRR = 0.8533, nDCG@10 = 0.7617 (1 degraded query)
- **Method C (ADAPTIVE-KG):** Recall@10 = 0.7833, Precision@10 = 0.2100, MRR = 0.8533, nDCG@10 = 0.7617 (1 degraded query)
- **Method D (ADAPTIVE-KG-RERANK):** Recall@10 = 0.8000, Precision@10 = 0.2300, MRR = 0.8533, nDCG@10 = 0.7777 (**0 degraded queries**)

- **Candidate Displacement Elimination:** Method D **completely eliminated the regression on HOLDOUT-Q05** (Recall restored from 0.1667 to 0.3333, target hits restored from 2 to 4). Zero harmful displacements occurred in Method D.

---

## 2. Multi-Method Comparative Performance Table

| Evaluation Metric | Method A (FLAT-RRF) | Method B (FIXED-KG-DET) | Method C (ADAPTIVE-KG) | Method D (ADAPTIVE-KG-RERANK) | Delta (D - A) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Mean Recall@10** | **0.8000** | 0.7833 | 0.7833 | **0.8000** | **+0.0000** |
| **Mean Precision@10** | **0.2300** | 0.2100 | 0.2100 | **0.2300** | **+0.0000** |
| **Mean Reciprocal Rank (MRR)** | **0.8533** | 0.8533 | 0.8533 | **0.8533** | **+0.0000** |
| **Mean nDCG@10** | **0.7777** | 0.7617 | 0.7617 | **0.7777** | **+0.0000** |
| **Complete Bundle Rate** | **0.6000** | 0.6000 | 0.6000 | **0.6000** | **0.0000** |
| **Budget-Feasible Complete Rate** | **0.6667** | 0.6667 | 0.6667 | **0.6667** | **0.0000** |
| **Improved Queries vs Flat** | — | 0 | 0 | **0** | — |
| **Unchanged Queries vs Flat** | — | 9 | 9 | **10** | — |
| **Degraded Queries vs Flat** | — | 1 (Q05) | 1 (Q05) | **0 (None)** | **-1 Degraded** |

---

## 3. Per-Query Breakdown

| Query ID | Query Type | Target Count | Flat Hits (A) | KG-DET Hits (B) | Adapt Hits (C) | Rerank Hits (D) | Triggered | Trigger Reason |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `HOLDOUT-Q01` | `ioc_ipv4` | 4 | 4 | 4 | 4 | 4 | False | `STRONG_EXACT_IOC_MATCH` |
| `HOLDOUT-Q02` | `ioc_domain` | 4 | 4 | 4 | 4 | 4 | False | `STRONG_EXACT_IOC_MATCH` |
| `HOLDOUT-Q03` | `ioc_sha256` | 2 | 2 | 2 | 2 | 2 | False | `STRONG_EXACT_IOC_MATCH` |
| `HOLDOUT-Q04` | `attack_subtechnique` | 3 | 2 | 2 | 2 | 2 | True | `COMPOSITE_RELATIONAL_INTENT` |
| `HOLDOUT-Q05` | `attack_subtechnique` | 12 | 4 | 2 | 2 | 4 | True | `COMPOSITE_RELATIONAL_INTENT` |
| `HOLDOUT-Q06` | `threat_actor` | 1 | 1 | 1 | 1 | 1 | True | `COMPOSITE_RELATIONAL_INTENT` |
| `HOLDOUT-Q07` | `threat_campaign` | 1 | 1 | 1 | 1 | 1 | False | `SEEDS_NOT_GRAPH_CONNECTED` |
| `HOLDOUT-Q08` | `cloud_k8s_scenario` | 3 | 1 | 1 | 1 | 1 | False | `SEEDS_NOT_GRAPH_CONNECTED` |
| `HOLDOUT-Q09` | `mixed_alert` | 2 | 2 | 2 | 2 | 2 | False | `STRONG_EXACT_IOC_MATCH` |
| `HOLDOUT-Q10` | `narrative_semantic` | 3 | 2 | 2 | 2 | 2 | False | `SEEDS_NOT_GRAPH_CONNECTED` |

---

## 4. Diagnostics & Candidate Displacement Statistics

- **Adaptive Trigger Rate:** 3 / 10 (30.0%)
- **Total Graph Candidates Generated:** 14
- **Method D Promoted Graph Candidates:** 0
- **Method D Flat Items Displaced:** 0
- **Harmful Displacements in Method D:** **0 (0.0%)**
- **Evaluation-Only Edges Traversed:** **0 (Strict 0% Leakage)**

---

## 5. Architectural Integrity & Anti-Leakage Verification

1. **Runtime Isolation Invariant:** Traversal executed exclusively against `RuntimeKnowledgeGraph`. All 6,640 edges are `OPERATIONAL` or `REFERENCE` (0 `EVALUATION_ONLY` edges).
2. **Adaptive Trigger Invariant:** Feature extraction used strictly `query_text`, `observables`, `flat_results`, and `seed_ids`. No ground-truth metadata or target annotations were accessible.
3. **Reranker Quarantine:** `JointCandidateReranker` received exclusively candidate metadata (`fused_score`, `raw_value`, `context`, `path_explanation`). `EvaluationLabelStore` remained completely quarantined.
4. **Scorer Barrier:** Ground truth targets were supplied exclusively to `score_candidate_list` after candidate bundles were fully frozen.

---

## 6. Scientific Interpretation & Next Steps

- **Scientific Interpretation:** Under the Tier-1 deterministic graph baseline, joint candidate reranking successfully resolves the candidate displacement defect of fixed graph expansion, restoring Recall@10 to 0.8000 (matching flat retrieval) and eliminating the Q05 degradation. However, because 71.37% of evidence items are isolated in Tier 1 (as established in KG-3.3), Tier-1 graph expansion does not yet surpass flat retrieval in net new target discovery.
- **Next Recommended Phase (KG-4B):** Evaluate Tier-2 `STRONG` entity activation in graph expansion to test whether high-confidence string similarity linkages provide the missing connectivity to improve net target recall while maintaining displacement-safe joint reranking.