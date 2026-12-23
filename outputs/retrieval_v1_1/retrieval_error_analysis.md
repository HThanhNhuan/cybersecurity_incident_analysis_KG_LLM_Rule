# Retrieval v1.1 Error Analysis & Fusion Diagnostic Report

**Milestone**: Retrieval v1.1 Error Analysis + Fusion Tuning  
**Evaluation Set**: Pilot Dev Set (N=10 authentic queries)  
**Generated**: October 08, 2026  

---

## 1. Executive Summary & The Hybrid Underperformance Paradox

In the Retrieval v1 baseline, **Exact + BM25 (Ablation C)** achieved superior ranking metrics across all evaluation criteria:
- **Exact + BM25**: MRR **0.9500**, Recall@10 **0.9000**, nDCG@10 **0.8826**
- **Hybrid RRF**: MRR **0.8750**, Recall@10 **0.8500**, nDCG@10 **0.8207**

Standard information retrieval theory expects hybrid fusion to equal or exceed individual retrievers. In this threat intelligence corpus, however, uniform Reciprocal Rank Fusion ($k=60$) underperformed Exact+BM25. This error analysis diagnoses the root causes across all 10 pilot queries, examining dense score distributions, ranking displacements, and catalog artifacts.

---

## 2. Failure Mode Taxonomy & Distribution

| Failure Category | Queries Impacted | Mechanism & Manifestation |
|---|---|---|
| **Dense Intrusion / Literal Token Dilution** | EVAL-Q03, EVAL-Q06 | Dense embeddings retrieve broad detection analytics with generic security vocabulary, displacing specific IOCs or entity records. |
| **Duplicate / Multi-Representation Competition** | EVAL-Q08, EVAL-Q09 | Ingested catalog contains identical or near-identical evidence representations; unannotated variants take rank 1. |
| **Sub-scenario Granularity Mismatch** | EVAL-Q08 | Ground truth aggregates multiple distinct vendor configurations (Helm vs. GCP YAML) not simultaneously requested in query text. |
| **Vocabulary Overlap in Generic Execution** | EVAL-Q05, EVAL-Q06 | Common words ('powershell', 'credential', 'memory') appear across thousands of catalog documents. |

---

## 3. Deep-Dive Case Studies

### Case Study 1: EVAL-Q06 (Threat Software / Mimikatz `S0002`)
- **Query Text**: `Mimikatz S0002 credential dumping lsass memory access Sekurlsa`
- **Target Evidence**: `a8ce82bf-5ea1-5012-b9dd-7ce05107d7a7` (MITRE Software S0002) & `55efacab-f33d-5aa9-8b41-f569e68f9b37` (Report record)
- **Exact+BM25 Rank**: `a8ce82bf` ranked **#2** (MRR = 0.5000, nDCG@10 = 0.3869).
- **Hybrid RRF Rank**: `a8ce82bf` fell to **#4** (MRR = 0.2500, nDCG@10 = 0.2641).
- **Displacement Mechanism**: Dense retrieval assigned high similarity scores (~0.65-0.70) to generic detection rules (`DET0057`, `DET0437`, `AN0650`) that matched words like 'lsass', 'credential', and 'memory'. Under uniform RRF ($1/(60+\text{rank})$), these generic rules accumulated enough reciprocal score to jump ahead of the authoritative software entity card.
- **Diagnostic Takeaway**: For queries targeting specific software or threat actors by name/ID, generic dense similarity acts as noise. The retriever must weight lexical/exact signals higher than dense similarity when entity identifiers are present.

### Case Study 2: EVAL-Q08 (Kubernetes CSI Driver Scenario `secrets-store-csi-driver`)
- **Query Text**: `secrets-store-csi-driver helm repo kubernetes vault token secret provider`
- **Target Evidence**: `9d878f60-ffe6-5997-9d86-17b9fe3a089e` (Helm chart repo URL) & `b3f716c4-a7e9-5508-b074-d9ef84174163` (GCP plugin YAML)
- **Observed Ranks**: `9d878f60` ranked **#1** across all methods (Exact+BM25, Exact+Dense, Hybrid RRF). Record `b3f716c4` ranked **#31** in Dense and **>50** in BM25.
- **Displacement Mechanism**: Record `9d878f60` explicitly contains `helm repo add secrets-store-csi-driver...` which matches the query terms verbatim. Record `b3f716c4` describes GCP Workload Identity installation using `kubectl apply` without mentioning 'helm' or 'vault'. Because the query was formulated around Helm/Vault, lexical matching on the second record was impossible.
- **Diagnostic Takeaway**: This is a benchmark granularity artifact rather than a retrieval failure. The retriever retrieved the exact relevant resource requested by the query text.

### Case Study 3: EVAL-Q03 (Literal Domain IOC `web.johnmccrea.com`)
- **Query Text**: `web.johnmccrea.com suspicious domain resolution dns request`
- **Target Evidence**: 4 DigitalSide feed records matching the domain.
- **Exact+BM25**: All 4 target records ranked in top 10 (**Ranks #1, #2, #6, #7**; Recall@10 = **1.0**, nDCG@10 = **0.9059**).
- **Hybrid RRF**: Only 2 target records remained in top 10 (**Ranks #1, #2**; Recall@10 dropped to **0.50**, nDCG@10 to **0.6367**).
- **Displacement Mechanism**: Dense retrieval assigned moderate cosine similarity to generic network analytics (`AN1995`, `AN0111`, `AN1331`). In Hybrid RRF, these generic analytics accumulated $1/(60+\text{rank})$ and displaced target records #6 and #7 out of the top-10 boundary.
- **Diagnostic Takeaway**: For pure IOC lookup queries, dense retrieval has near-zero discriminative utility and introduces ranking noise. IOC-heavy queries should suppress or severely down-weight dense retrieval.

---

## 4. Query-by-Query Detailed Analysis

| Query ID | Type | Ground Truth Targets | Exact+BM25 Ranks | Hybrid RRF Ranks | Status | Primary Displacers in Hybrid Top-10 |
|---|---|---:|---|---|:---:|---|
| **EVAL-Q01** | `ioc_ipv4` | 9 | #1, #2, #3, #4, #5, #6, #7, #8, #9 | #1, #2, #3, #4, #5, #6, #7, #8, #9 | Intact | None |
| **EVAL-Q02** | `ioc_sha256` | 2 | #1, #2 | #1, #2 | Intact | 5f4896b617bc438, 64fad232e197d1b, ac86b48cbea2091 |
| **EVAL-Q03** | `ioc_domain` | 4 | #1, #2, #6, #7 | #1, #2 | **Degraded** | DET0310, AN1995, AN0111 |
| **EVAL-Q04** | `attack_subtechnique` | 1 | #1 | #1 | Intact | AN0301, T1608.005, AN0299 |
| **EVAL-Q05** | `attack_subtechnique` | 2 | #1, #2 | #1, #2 | Intact | T1059, T1086, T1059 |
| **EVAL-Q06** | `threat_software` | 2 | #2 | #4 | **Degraded** | DET0057, DET0437, AN0650 |
| **EVAL-Q07** | `threat_software` | 1 | #1 | #1 | Intact | DET0281, DET0002, S0164 |
| **EVAL-Q08** | `cloud_k8s_scenario` | 2 | #1 | #1 | Intact | Write a detecti, kubernetes.io, secrets-store.c |
| **EVAL-Q09** | `mixed_alert` | 2 | #1, #3 | #2, #3 | **Degraded** | http://194.120., http://194.120. |
| **EVAL-Q10** | `sparse_ticket` | 3 | #1, #2, #3 | #1, #2, #3 | Intact | None |

---

## 5. Architectural Implications for Retrieval v1.1

The diagnostic findings provide clear mathematical justification for two enhancements:
1. **Query-Aware Structural Routing**: Ticket structure reveals retrieval intent without peeking at gold labels:
   - If the ticket contains explicit network/file IOCs, dense retrieval must be down-weighted ($w_{\text{dense}} \le 0.1$) to prevent token dilution.
   - If the ticket is narrative or high-level semantic, dense retrieval should have equal or higher weight ($w_{\text{dense}} \ge 0.5$).
2. **Weighted Reciprocal Rank Fusion**:
   $$\text{Score}(d) = \text{exact\_boost} + w_{\text{bm25}} \cdot \frac{1}{k + \text{rank}_{\text{bm25}}(d)} + w_{\text{dense}} \cdot \frac{1}{k + \text{rank}_{\text{dense}}(d)}$$
   Dynamic weights $(w_{\text{bm25}}, w_{\text{dense}})$ eliminate the rigid equal-weight assumption of standard RRF while retaining rank-based stability and guaranteeing exact match priority.
