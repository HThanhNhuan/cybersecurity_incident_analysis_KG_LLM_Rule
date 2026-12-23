# Experimental Evaluation Design & Metrics

This document outlines the multi-stage experimental evaluation framework designed to evaluate each component of the `thesis-cti` research pipeline.

---

## 1. Multi-Stage Evaluation Framework

The thesis research investigates whether knowledge-graph-guided evidence retrieval and deterministic grounding validation improve the precision, grounding, and quality of automated detection engineering compared to flat retrieval baselines.

```
+-----------------------------------------------------------------------------+
| Stage 1: Entity Resolution & Data Quality Evaluation                       |
| - Metric: Auto-merge Precision, Provenance Preservation Rate                |
| - Dataset: Stratified N=50 manual adjudication sample                       |
+-----------------------------------------------------------------------------+
                                       │
                                       ▼
+-----------------------------------------------------------------------------+
| Stage 2: Hybrid Evidence Retrieval Evaluation                              |
| - Metric: Precision@k, Recall@k, MRR, nDCG@10                               |
| - Dataset: 10-query staged reference comparative set                        |
+-----------------------------------------------------------------------------+
                                       │
                                       ▼
+-----------------------------------------------------------------------------+
| Stage 3: Knowledge Graph Expansion & Candidate Reranking Evaluation         |
| - Metric: Precision@10, Recall@10, Complete Bundle Rate, Candidate Disp.    |
| - Dataset: 10-query staged reference comparative set                        |
+-----------------------------------------------------------------------------+
                                       │
                                       ▼
+-----------------------------------------------------------------------------+
| Stage 4: Grounded LLM Detection Specification Evaluation                    |
| - Metric: Contract Validation Rate, Validated Confidence, Repair Efficiency |
| - Dataset: Controlled live smoke fixtures & synthetic edge-case tickets     |
+-----------------------------------------------------------------------------+
                                       │
                                       ▼
+-----------------------------------------------------------------------------+
| Stage 5: Rule Execution & Experimental Evaluation (COMPLETED / RULE-5)      |
| - Metric: TP, FP, TN, FN, Precision, Recall, Macro-F1, Micro-F1, FPR       |
| - Dataset: Controlled Labeled Benchmark (15 unique events, 15 eval pairs)   |
+-----------------------------------------------------------------------------+
```

---

## 2. Metrics & Formal Definitions

### 2.1 Retrieval & Ranking Metrics
- **Recall@k:** Proportion of target evidence records recovered in top-$k$ candidates:
  $$\text{Recall@k} = \frac{|\text{Retrieved}_k \cap \text{Targets}|}{|\text{Targets}|}$$
- **Precision@k:** Proportion of retrieved top-$k$ items that are relevant targets:
  $$\text{Precision@k} = \frac{|\text{Retrieved}_k \cap \text{Targets}|}{k}$$
- **Mean Reciprocal Rank (MRR):** Reciprocal rank of the first relevant target record:
  $$\text{MRR} = \frac{1}{|Q|} \sum_{q \in Q} \frac{1}{\text{rank}_q(\text{first target})}$$
- **Normalized Discounted Cumulative Gain (nDCG@k):** Position-weighted relevance normalized against ideal ranking.
- **Complete Bundle Rate:** Proportion of queries where 100% of target evidence items are recovered within budget $k$.

### 2.2 Specification & Grounding Metrics
- **Grounding Contract Pass Rate:** Proportion of LLM drafts achieving `ValidationStatus.VERIFIED`.
- **Top-Level Evidence Consistency Rate:** Proportion of drafts satisfying $\text{set}(evidence\_ids) == \text{COMPONENT\_EVIDENCE}$.
- **Repair Convergence Rate:** Proportion of drafts requiring and successfully resolved by a single bounded repair cycle.

---

## 3. Cross-References

- Data Split Principles: [DATA_SPLIT_POLICY.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/DATA_SPLIT_POLICY.md)
- Complete Ablation Summary: [BASELINES_ABLATIONS.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/BASELINES_ABLATIONS.md)
- Retrieval Staged Results: [RETRIEVAL_EVALUATION.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_EVALUATION.md)
- KG Adaptive Results: [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)

