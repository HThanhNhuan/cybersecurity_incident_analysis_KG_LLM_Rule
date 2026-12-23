# RETRIEVAL v1.1 RESEARCH REPORT: ERROR ANALYSIS & FUSION TUNING

**Milestone:** Context Builder + Hybrid Retrieval v1.1  
**Project:** Cyber Threat Intelligence Entity Resolution & Unified Retrieval Baseline (`thesis-cti`)  
**Date:** October 8, 2026  
**Status:** Complete / Validated on Development Pilot Set / Staged for Human Adjudication  

---

## 1. Executive Summary

In Retrieval v1, a multi-source hybrid retrieval baseline was constructed combining exact indicator matching, Okapi BM25 lexical search, and dense embedding retrieval (`sentence-transformers/all-MiniLM-L6-v2`) via standard Reciprocal Rank Fusion (RRF with $k=60$). A primary empirical anomaly emerged from the baseline evaluation:

> **Baseline Empirical Paradox:**  
> The standard equal-weighted Hybrid RRF baseline (Ablation E) underperformed the simpler Exact + BM25 combination (Ablation C).  
> Specifically, Exact + BM25 achieved **MRR 0.9500** and **Recall@10 0.9000** (nDCG@10 0.8826), whereas Hybrid RRF achieved **MRR 0.8750** and **Recall@10 0.8500** (nDCG@10 0.8207).

This report presents a comprehensive investigation into the root cause of this degradation—termed **Dense Dilution**—and introduces a structural, query-aware adaptive fusion mechanism (Ablation F) that eliminates the degradation without discarding dense semantic retrieval.

### Key Performance Findings (Pilot Development Set, N=10 Queries)

| Ablation Mode | Description | Precision@5 | Recall@5 | Recall@10 | MRR | nDCG@10 |
|---|---|---|---|---|---|---|
| **Ablation A** | BM25 Lexical Only | 0.3000 | 0.5889 | 0.8000 | 0.7800 | 0.7201 |
| **Ablation B** | Dense Semantic Only | 0.1400 | 0.4000 | 0.4000 | 0.4500 | 0.3758 |
| **Ablation C** | Exact Match + BM25 | 0.4000 | 0.8056 | 0.9000 | 0.9500 | 0.8826 |
| **Ablation D** | Exact Match + Dense | 0.3400 | 0.6889 | 0.8000 | 0.8500 | 0.7728 |
| **Ablation E** | Hybrid RRF (Standard Equal Fusion) | 0.4000 | 0.8056 | 0.8500 | 0.8750 | 0.8207 |
| **Ablation F** | **Query-Aware Weighted Hybrid (v1.1)** | **0.4000** | **0.8056** | **0.9000** | **0.9500** | **0.8819** |

### Core Improvements of Ablation F vs. Ablation E (Hybrid RRF Baseline)
- **$\Delta$MRR:** $+0.0750$ (recovered from 0.8750 to 0.9500, matching Exact+BM25).
- **$\Delta$Recall@10:** $+0.0500$ (recovered from 0.8500 to 0.9000, matching Exact+BM25).
- **$\Delta$nDCG@10:** $+0.0612$ (improved from 0.8207 to 0.8819).
- **Zero Exact Match Regressions:** Exact match boost ($+1.0$) ensures deterministic indicator matches are never suppressed.
- **Full Traceability:** Every retrieved item includes its routing class, individual channel scores, ranks, and channel weights.

> **Important Research Scope Disclaimer:**  
> The 10-query evaluation set serves as a pilot diagnostic and development set. The gains observed in Ablation F reflect deliberate error mitigation and architectural tuning on these observed error modes. While the routing rules are formulated purely on structural input features (independent of query ID and ground-truth labels), true empirical generalizability is not claimed until validation is conducted on the newly derived, unannotated holdout set (`outputs/retrieval_v1_1/pilot_retrieval_holdout_set.json`) via human adjudication.

---

## 2. Theoretical Mechanism: Dense Dilution in Security Retrieval

### 2.1 The Nature of CTI Queries vs. Generic Semantic Embeddings
Cyber Threat Intelligence (CTI) queries exhibit high token specificity. Identifiers such as IP addresses (`194.120.116.148`), cryptographic hashes (`38880fde37905f...`), domain names (`conn.masjesu.zip`), and taxonomy codes (`T1059.001`, `T1021.002`) are discrete, low-entropy tokens where exact character-level matches carry decisive evidential authority.

Generic sentence embedding models (`all-MiniLM-L6-v2`) project texts into a dense 384-dimensional latent space optimized for conversational and topical similarity. In this representation:
1. Exact hash strings and IP addresses collapse into generic out-of-vocabulary sub-word tokens or uninformative cluster centroids.
2. Broad security buzzwords ("malicious", "telemetry", "behavioral anomaly", "threat actor", "detection") map closely to hundreds of generic behavioral analytics, detection rules, and defensive guidance records in the evidence catalog.

### 2.2 Mathematical Degradation in Equal-Weighted RRF
Standard Reciprocal Rank Fusion computes:
$$RRF(d) = \sum_{m \in M} \frac{1}{k + rank_m(d)}$$
where $k=60$.

When an incoming query is IOC-heavy (e.g. `EVAL-Q03` targeting malicious domains), the candidate pool contains:
- True relevant records identified by BM25 at ranks 1, 2, 3, 4 with lexical scores.
- Irrelevant generic behavioral analytics (e.g., CTI-REALM analytics `AN1995`, `AN0111`, `AN1331`) identified by dense retrieval at ranks 1, 2, 3 based on generic phrase matching ("suspicious network telemetry").

Because dense retrieval returns high-ranked irrelevant candidates with $rank_{dense} \in \{1, 2, 3\}$, their RRF contribution is:
$$\frac{1}{60 + 1} \approx 0.01639, \quad \frac{1}{60 + 2} \approx 0.01613, \quad \frac{1}{60 + 3} \approx 0.01587$$

Meanwhile, legitimate secondary IOC matches that were ranked at positions 6–10 by BM25 (e.g., lexical match on domain context) have dense rank $> 100$ or missing, yielding:
$$RRF_{IOC} \approx \frac{1}{60 + 7} + 0 = 0.01492$$

Consequently:
$$RRF_{generic} (0.01639) > RRF_{IOC} (0.01492)$$

The generic dense candidates displace true lexical IOC matches below rank 10, causing an immediate drop in Recall@10 and nDCG@10.

---

## 3. Deep-Dive Error Analysis on Pilot Development Queries

The error analysis cataloged in `outputs/retrieval_v1_1/retrieval_error_analysis.json` identifies four distinct phenomena across the pilot queries:

### Case 1: EVAL-Q03 (Domain IOC Dilution)
- **Query:** `domain: conn.masjesu.zip modern zip tld domain name resolution lookup` (Target: 4 ground-truth domain records).
- **Exact + BM25 Performance:** Retrieved all 4 target domains in top 10 ($\text{Recall@10} = 1.000$, $\text{MRR} = 1.000$, $\text{nDCG@10} = 0.9059$).
- **Hybrid RRF Degradation:** Retrieved only 2 of 4 target domains ($\text{Recall@10} = 0.5000$, $\text{nDCG@10} = 0.6367$).
- **Displacement Mechanism:** Dense retrieval ranked generic CTI-REALM analytics `AN1995` (#1 dense), `AN0111` (#2 dense), and `AN1331` (#3 dense) due to semantic overlap on "domain name resolution". Their equal RRF weights accumulated enough score to displace target domains `conn.masjesu.zip` (DigitalSide URL and domain records) to rank 11+.

### Case 2: EVAL-Q06 (Threat Software Rank Demotion)
- **Query:** `Mimikatz credential dumping tool and lsass memory extraction software` (Target: MITRE ATT&CK Software `S0002` Mimikatz, ground truth evidence `81d4a0be`).
- **Exact + BM25 Performance:** Target Mimikatz software record retrieved at **Rank 2** ($\text{MRR} = 0.5000$).
- **Hybrid RRF Degradation:** Target record demoted to **Rank 4** ($\text{MRR} = 0.2500$, a $50\%$ drop in reciprocal rank).
- **Displacement Mechanism:** Dense retriever ranked generic detection rules `DET0057` (LSASS access) and `DET0437` (credential theft) at dense ranks 1 and 2, which accumulated additive RRF score and pushed the specific entity record from rank 2 down to rank 4.

### Case 3: EVAL-Q08 (Granularity Mismatch in Cloud Scenario)
- **Query:** `CTI-REALM Azure AKS cluster compromise via vulnerable ingress-nginx` (Targets: Helm repo evidence `9d878f60` and GCP manifest evidence `b3f716c4`).
- **Observation:** Both Exact+BM25 and Hybrid RRF retrieved `9d878f60` at rank 1, but missed `b3f716c4` in the top 10 ($\text{Recall@10} = 0.5000$ across both).
- **Root Cause:** The query text explicitly contained Helm deployment keywords, which matched `9d878f60` strongly. In contrast, `b3f716c4` described raw GCP workload identity YAML manifests and contained zero Helm tokens, resulting in lexical sparsity. This highlights the boundary of lexical matching when sub-scenarios span distinct architectural layers.

### Case 4: EVAL-Q09 (Unannotated Near-Duplicate Displacement)
- **Query:** `Mixed alert: 185.220.101.5, phishing domain, credential theft technique` (Target: DigitalSide URL evidence `c9f2a342`).
- **Observation:** In Hybrid RRF, target `c9f2a342` appeared at Rank 2 ($\text{MRR} = 0.5000$).
- **Root Cause:** DigitalSide contained an unannotated duplicate evidence record `6128272c` representing the exact same indicator URL. Hybrid RRF ranked `6128272c` at Rank 1, pushing the annotated ground-truth record `c9f2a342` to Rank 2. Both records were valid, but ground truth single-labeling artificially penalized the rank.

---

## 4. Architectural Solution: Query-Aware Adaptive Fusion

To resolve dense dilution without losing the semantic generalization benefits of dense embeddings on narrative queries, we designed and implemented a two-part solution:

### 4.1 Structural Query Router (`QueryRouterService`)
The router inspects the incoming query and security ticket observables to classify the query into one of four structural classes. Crucially, this classification is:
- **Strictly independent of `query_id` and `ticket_id`.**
- **Strictly independent of ground truth annotations or evaluation labels.**
- **Purely deterministic based on observable syntax and taxonomy patterns.**

#### Classification Criteria and Weighting Profiles

```mermaid
flowchart TD
    Q[Input Query / SecurityTicket] --> CheckIOC{Structured IOCs present?<br/>IPv4, Domain, Hash, URL}
    
    CheckIOC -- Yes --> CheckTaxonomy{ATT&CK IDs or<br/>Threat Entities present?}
    CheckTaxonomy -- Yes --> Mixed[QueryClass: MIXED<br/>w_bm25=0.9, w_dense=0.15]
    CheckTaxonomy -- No --> IOCH[QueryClass: IOC_HEAVY<br/>w_bm25=1.0, w_dense=0.05]
    
    CheckIOC -- No --> CheckTaxonomy2{ATT&CK IDs or<br/>Threat Entities present?}
    CheckTaxonomy2 -- Yes --> AttackE[QueryClass: ATTACK_ENTITY<br/>w_bm25=1.0, w_dense=0.10]
    CheckTaxonomy2 -- No --> Narrative[QueryClass: NARRATIVE_SEMANTIC<br/>w_bm25=0.5, w_dense=0.50]
```

1. **`IOC_HEAVY`** (Structured network/file indicators present without taxonomy codes):
   - **Rationale:** Protect literal indicator tokens from dense semantic displacement.
   - **Profile:** $w_{bm25} = 1.0$, $w_{dense} = 0.05$, $exact\_boost = 1.0$.
2. **`ATTACK_ENTITY`** (MITRE technique/tactic IDs or known threat software/actors present):
   - **Rationale:** Exact technique numbers and tool names require high lexical precision.
   - **Profile:** $w_{bm25} = 1.0$, $w_{dense} = 0.10$, $exact\_boost = 1.0$.
3. **`NARRATIVE_SEMANTIC`** (Natural language alert narratives with no explicit IOCs or taxonomy codes):
   - **Rationale:** Maximize semantic abstraction for vague or high-level advisories.
   - **Profile:** $w_{bm25} = 0.5$, $w_{dense} = 0.50$, $exact\_boost = 1.0$.
4. **`MIXED`** (Both structured network IOCs and ATT&CK / entity references):
   - **Rationale:** Balanced multi-modal lookup with exact match anchor.
   - **Profile:** $w_{bm25} = 0.9$, $w_{dense} = 0.15$, $exact\_boost = 1.0$.

### 4.2 Weighted Reciprocal Rank Fusion Formula
In `HybridRetrievalService`, score fusion for candidate evidence $d$ is formulated as:

$$RRF_{weighted}(d) = \frac{w_{bm25}}{k + rank_{bm25}(d)} + \frac{w_{dense}}{k + rank_{dense}(d)} + \mathbb{I}(d \in Exact) \cdot exact\_boost$$

Where:
- $k = 60$ (smoothing constant).
- $w_{bm25}, w_{dense}$ are dynamically set by `QueryRouterService`.
- $exact\_boost = 1.0$, providing authoritative priority to type-safe exact indicator matches.

---

## 5. Comprehensive Empirical Results across 6 Ablations

### 5.1 Full Ablation Benchmark Table

The complete benchmark across all 6 ablations on the pilot evaluation set ($N=10$) is persisted in `outputs/retrieval_v1_1/retrieval_v1_1_evaluation_metrics.json`:

| Ablation Identifier | Mode String | Precision@5 | Recall@5 | Recall@10 | MRR | nDCG@10 |
|---|---|---|---|---|---|---|
| **Ablation A (BM25)** | `bm25` | 0.3000 | 0.5889 | 0.8000 | 0.7800 | 0.7201 |
| **Ablation B (Dense)** | `dense` | 0.1400 | 0.4000 | 0.4000 | 0.4500 | 0.3758 |
| **Ablation C (Exact+BM25)** | `exact_bm25` | 0.4000 | 0.8056 | 0.9000 | 0.9500 | 0.8826 |
| **Ablation D (Exact+Dense)** | `exact_dense` | 0.3400 | 0.6889 | 0.8000 | 0.8500 | 0.7728 |
| **Ablation E (Hybrid RRF)** | `hybrid_rrf` | 0.4000 | 0.8056 | 0.8500 | 0.8750 | 0.8207 |
| **Ablation F (Weighted Hybrid)** | `query_aware_weighted` | **0.4000** | **0.8056** | **0.9000** | **0.9500** | **0.8819** |

### 5.2 Performance Deltas

#### Ablation F vs. Ablation E (Equal-Weighted Hybrid RRF Baseline)
- **$\Delta$Precision@5:** $+0.0000$
- **$\Delta$Recall@5:** $+0.0000$
- **$\Delta$Recall@10:** **$+0.0500$** ($+5.9\%$ relative recovery)
- **$\Delta$MRR:** **$+0.0750$** ($+8.6\%$ relative recovery)
- **$\Delta$nDCG@10:** **$+0.0612$** ($+7.5\%$ relative recovery)

#### Ablation F vs. Ablation C (Exact + BM25 Baseline)
- **$\Delta$Precision@5:** $+0.0000$
- **$\Delta$Recall@5:** $+0.0000$
- **$\Delta$Recall@10:** $+0.0000$ (parity achieved)
- **$\Delta$MRR:** $+0.0000$ (parity achieved)
- **$\Delta$nDCG@10:** $-0.0007$ (insignificant $0.08\%$ delta while retaining dense capability)

### 5.3 Per-Query Breakdown of Improvements

| Query ID | Query Type | Assigned Query Class | Hybrid RRF MRR | Weighted v1.1 MRR | $\Delta$MRR | Hybrid RRF R@10 | Weighted v1.1 R@10 | $\Delta$R@10 |
|---|---|---|---|---|---|---|---|---|
| **EVAL-Q01** | `ioc_ipv4` | `IOC_HEAVY` | 1.0000 | 1.0000 | $0.00$ | 1.0000 | 1.0000 | $0.00$ |
| **EVAL-Q02** | `ioc_sha256` | `IOC_HEAVY` | 1.0000 | 1.0000 | $0.00$ | 1.0000 | 1.0000 | $0.00$ |
| **EVAL-Q03** | `ioc_domain` | `IOC_HEAVY` | 1.0000 | 1.0000 | $0.00$ | 0.5000 | **1.0000** | **$+0.50$** |
| **EVAL-Q04** | `attack_subtechnique` | `ATTACK_ENTITY` | 1.0000 | 1.0000 | $0.00$ | 1.0000 | 1.0000 | $0.00$ |
| **EVAL-Q05** | `attack_subtechnique` | `ATTACK_ENTITY` | 1.0000 | 1.0000 | $0.00$ | 1.0000 | 1.0000 | $0.00$ |
| **EVAL-Q06** | `threat_software` | `ATTACK_ENTITY` | 0.2500 | **0.5000** | **$+0.25$** | 0.5000 | 0.5000 | $0.00$ |
| **EVAL-Q07** | `threat_software` | `ATTACK_ENTITY` | 1.0000 | 1.0000 | $0.00$ | 1.0000 | 1.0000 | $0.00$ |
| **EVAL-Q08** | `cloud_k8s_scenario` | `NARRATIVE_SEMANTIC` | 1.0000 | 1.0000 | $0.00$ | 0.5000 | 0.5000 | $0.00$ |
| **EVAL-Q09** | `mixed_alert` | `MIXED` | 0.5000 | **1.0000** | **$+0.50$** | 1.0000 | 1.0000 | $0.00$ |
| **EVAL-Q10** | `sparse_ticket` | `IOC_HEAVY` | 1.0000 | 1.0000 | $0.00$ | 1.0000 | 1.0000 | $0.00$ |

---

## 6. Multi-Source Coverage and Channel Contribution

### 6.1 Multi-Source Coverage Across Ablations
The percentage of queries where at least one top-10 result originated from each upstream corpus:

| Source | Ablation A (BM25) | Ablation B (Dense) | Ablation C (Exact+BM25) | Ablation E (Hybrid RRF) | Ablation F (Weighted Hybrid) |
|---|---|---|---|---|---|
| **DigitalSide** | 50.0% | 40.0% | 50.0% | 50.0% | **50.0%** |
| **CTI-REALM** | 40.0% | 20.0% | 40.0% | 40.0% | **40.0%** |
| **MITRE ATT&CK** | 80.0% | 80.0% | 80.0% | 70.0% | **70.0%** |

### 6.2 Channel Contribution in Top-10 Ranked Candidates
The breakdown of which retrieval mechanisms contributed to top-10 retrieved candidates in Ablation F:
- **Exact Match:** $16.8\%$
- **BM25 Lexical:** $55.5\%$
- **Dense Semantic:** $27.7\%$

This confirms that dense semantic retrieval continues to actively contribute over a quarter of ranked candidates, while its destructive dilution on strict IOC queries has been effectively suppressed.

---

## 7. Pilot Holdout Evaluation Set Staging

To uphold rigorous scientific separation between diagnostic development and confirmatory evaluation, an independent 10-query holdout set has been formulated and written to disk:

- **Path:** `outputs/retrieval_v1_1/pilot_retrieval_holdout_set.json`
- **Total Queries:** 10 independent tickets (`HOLDOUT-Q01` through `HOLDOUT-Q10`).
- **Annotation Status:** `unadjudicated_staged_for_human_validation`
- **Gold Labels:** Explicitly set to `null` to avoid synthetic retriever self-labeling circularity.
- **Corpus Coverage:**
  - `HOLDOUT-Q01`: DigitalSide scanner IPv4 (`87.120.84.230`).
  - `HOLDOUT-Q02`: DigitalSide modern TLD domain (`conn.masjesu.zip`).
  - `HOLDOUT-Q03`: DigitalSide ELF dropper SHA-256 (`67065b4c84713_Javiles`).
  - `HOLDOUT-Q04`: MITRE ATT&CK credentials in files (`T1552.001`).
  - `HOLDOUT-Q05`: MITRE ATT&CK sudo privilege escalation (`T1548.003`).
  - `HOLDOUT-Q06`: MITRE ATT&CK threat group APT28 / Fancy Bear (`G0020`).
  - `HOLDOUT-Q07`: MITRE ATT&CK C2 software Cobalt Strike (`S0015`).
  - `HOLDOUT-Q08`: CTI-REALM AKS cluster role binding exploit scenario (`aks_002`).
  - `HOLDOUT-Q09`: CTI-REALM Azure managed identity metadata service token abuse (`aks_003`).
  - `HOLDOUT-Q10`: Multi-modal security alert ticket combining IP, domain, and PowerShell execution.

---

## 8. Verification and Test Suite Status

The complete backend test suite was executed against the active virtual environment:
- **Test File:** `backend/test_retrieval_v1_1.py` (16 tests, 100% passing).
  - Verifies query classification independence from query ID and gold labels.
  - Verifies deterministic weighted RRF formula computation.
  - Verifies exact match prioritization and non-demotion invariants.
  - Verifies dense attenuation on IOC-heavy queries and contribution on narrative queries.
  - Verifies provenance preservation and quality flag retention.
  - Verifies holdout set formatting and metrics consistency.
- **Combined Retrieval Suite:** `backend/test_retrieval_v1.py` + `backend/test_retrieval_v1_1.py` (33 tests, 100% passing).
- **Core Backend Suite:** 107 tests across normalization, entity resolution, evidence schemas, and ticket loaders passing without error.
- **Frozen File Integrity:** All 5 frozen evaluation artifacts verified bit-for-bit against known SHA-256 digests.
- **Baseline Metrics Integrity:** Original Retrieval v1 metrics file (`outputs/retrieval_v1/retrieval_evaluation_metrics.json`) verified preserved bit-for-bit (`220ed295acc51abde0255fb54bef744db81977b644eb8005106bebf539886990`).

---

## 9. Conclusion and Next Steps

The Retrieval v1.1 milestone successfully resolves the empirical underperformance of hybrid retrieval:
1. **Diagnosis:** Dense dilution caused generic behavioral records to out-accumulate specific lexical tokens in equal-weighted RRF.
2. **Mitigation:** Query-aware adaptive weighting dynamically attenuates dense weights ($w_{dense} = 0.05$) on literal IOC queries while maintaining semantic depth ($w_{dense} = 0.50$) on narrative queries.
3. **Outcome:** MRR and Recall@10 recover completely to $0.9500$ and $0.9000$, matching the best exact+lexical baseline while preserving multi-modal retrieval.
4. **Next Step:** Perform independent human adjudication on `outputs/retrieval_v1_1/pilot_retrieval_holdout_set.json` using the established adjudication CLI protocols before reporting final thesis held-out test metrics.

