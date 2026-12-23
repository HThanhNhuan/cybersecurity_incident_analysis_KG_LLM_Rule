# Retrieval v1.1 – Experiment and Staged Validation

## 1. Overview

Retrieval v1.1 evaluates multiple evidence-retrieval strategies for the threat evidence fusion pipeline.

The retrieval corpus contains evidence derived from multiple sources, including:

- DigitalSide threat intelligence
- CTI-REALM reports and benchmark samples
- MITRE ATT&CK reference knowledge

The retrieval layer is designed to support heterogeneous security queries such as:

- IOC lookup
- ATT&CK technique retrieval
- Threat actor retrieval
- Threat campaign retrieval
- Cloud/Kubernetes detection scenarios
- Narrative semantic queries

The evaluated retrieval strategies combine three main retrieval mechanisms:

- Exact matching
- BM25 lexical retrieval
- Dense semantic retrieval

---

## 2. Evaluation Methodology

Two evaluation stages were used.

### 2.1 Development / Pilot Evaluation

The pilot retrieval set was used during retrieval development and diagnostic analysis.

It was used to investigate:

- Exact-match behavior
- BM25 retrieval
- Dense retrieval
- Hybrid retrieval
- Query-aware weighting

Because these queries were used during development, results from this set are not treated as independent test results.

### 2.2 Staged Validation Set

A manually adjudicated staged validation set containing 10 queries was used after retrieval development.

The staged validation set contains the following query types:

| Query | Type |
|---|---|
| HOLDOUT-Q01 | IOC IPv4 |
| HOLDOUT-Q02 | IOC Domain |
| HOLDOUT-Q03 | IOC SHA256 |
| HOLDOUT-Q04 | ATT&CK Sub-technique |
| HOLDOUT-Q05 | ATT&CK Sub-technique |
| HOLDOUT-Q06 | Threat Actor |
| HOLDOUT-Q07 | Threat Campaign |
| HOLDOUT-Q08 | Cloud / Kubernetes Scenario |
| HOLDOUT-Q09 | Mixed Alert |
| HOLDOUT-Q10 | Narrative Semantic |

Manual labels were produced through:

> Human adjudication with AI-assisted decision support.

The labels should not be described as independently generated ground truth.

---

## 3. Adjudication Status

Final staged validation status:

```text
Total Queries:     10
Reviewed Count:    10 / 10
Remaining Count:   0
Status Complete:   YES

