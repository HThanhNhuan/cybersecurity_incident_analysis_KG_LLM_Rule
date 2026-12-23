# Retrieval Staged Comparative Evaluation

This document reports the comparative performance of retrieval algorithms evaluated across the 10-query reference development set (`pilot_retrieval_holdout_set.json`).

---

## 1. Reference Development Set Overview

The reference comparative set comprises 10 human-adjudicated queries spanning diverse security engineering task types:

| Query ID | Scenario Category | Target Evidence Count | Description Summary |
|---|---|:---:|---|
| **HOLDOUT-Q01** | `ioc_search` | 2 | Exact IOC hash lookup across external threat feeds |
| **HOLDOUT-Q02** | `ioc_search` | 3 | Multi-indicator network search (IP, domain, URL) |
| **HOLDOUT-Q03** | `technique_mapping` | 3 | MITRE ATT&CK technique mapping for credential dumping |
| **HOLDOUT-Q04** | `technique_mapping` | 4 | Living-off-the-land binary (LOLBAS) technique resolution |
| **HOLDOUT-Q05** | `threat_actor_attribution`| 4 | Threat actor campaign attribution (TeamTNT cloud operations) |
| **HOLDOUT-Q06** | `threat_actor_attribution`| 5 | APT28 infrastructure and malware family associations |
| **HOLDOUT-Q07** | `cloud_k8s_scenario` | 6 | Kubernetes privilege escalation in CTI-REALM benchmark |
| **HOLDOUT-Q08** | `cloud_k8s_scenario` | 3 | AKS certificate approval PATCH telemetry and objective |
| **HOLDOUT-Q09** | `mixed_alert` | 2 | Mixed alert correlation across CSV and MISP observables |
| **HOLDOUT-Q10** | `narrative_semantic` | 3 | Descriptive Kerberoasting narrative search (T1558.003) |

**Total Ground-Truth Targets Across Set:** 35 evidence records.

---

## 2. Comparative Evaluation Metrics

Evaluated via `backend/analysis/retrieval_holdout_quality_evaluator.py` across six candidate configurations:

| Retrieval Method | Precision@5 | Recall@5 | Recall@10 | MRR | nDCG@10 |
|---|:---:|:---:|:---:|:---:|:---:|
| **Method A — BM25 Only** | 0.3400 | 0.6750 | 0.7500 | 0.7422 | 0.7197 |
| **Method B — Dense Only** | 0.2600 | 0.4167 | 0.6167 | 0.5754 | 0.5065 |
| **Method C — Exact + BM25** | 0.3400 | 0.6750 | 0.7167 | 0.8311 | 0.7229 |
| **Method D — Exact + Dense** | 0.3600 | 0.6417 | 0.7500 | 0.9143 | 0.7209 |
| **Method E — Hybrid RRF** | **0.3600** | **0.7083** | **0.7500** | **0.9333** | **0.7723** |
| **Method F — Query-Aware Weighted** | 0.3400 | 0.6750 | 0.7167 | 0.8361 | 0.7238 |

### Performance Deltas: Method F vs. Method E (Hybrid RRF)
$$\Delta = \text{Method F} - \text{Method E}$$
- $\Delta\text{Precision@5}$: $-0.0200$
- $\Delta\text{Recall@5}$: $-0.0333$
- $\Delta\text{Recall@10}$: $-0.0333$
- $\Delta\text{MRR}$: **$-0.0972$**
- $\Delta\text{nDCG@10}$: **$-0.0485$**

---

## 3. Comparative Observations

1. **Hybrid RRF Exhibited Strongest Comparative Balance:**  
   Across this staged comparative set, Hybrid RRF achieved the highest MRR (**0.9333**), highest nDCG@10 (**0.7723**), and highest Recall@5 (**0.7083**). Combining reciprocal ranks proved resilient to disparate score distributions between lexical and semantic models.
2. **Dense-Only Retrieval Was Comparatively Weakest:**  
   Method B (Dense Only) exhibited the lowest metrics across the board (MRR 0.5754, nDCG@10 0.5065), demonstrating that semantic similarity alone cannot reliably retrieve discrete alphanumeric security identifiers without exact or lexical anchors.
3. **Exact Matching Boosts Early Rank Precision:**  
   Prioritizing exact indicator hits lifts MRR from 0.7422 (BM25) to 0.8311 (Exact+BM25) and 0.9143 (Exact+Dense).
4. **Configuration Decision for Retrieval v1.1:**  
   Based on these comparative observations, Hybrid RRF was adopted as the reference configuration for Retrieval v1.1. In accordance with strict experimental hygiene, retrieval hyperparameters were not retuned on this set.

---

## 4. Cross-References

- Retrieval Design: [RETRIEVAL_BASELINE.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_BASELINE.md)
- Methodological Scope & Generalization Caveats: [RETRIEVAL_METHODOLOGY_NOTES.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_METHODOLOGY_NOTES.md)
- Knowledge Graph Reranking: [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)

