# KG-EVAL-1.1: Staged Comparative Evaluation Report (Leakage-Controlled)

**Date of Evaluation:** October 13, 2026  
**Benchmark:** 10-query human-adjudicated holdout set (`pilot_retrieval_holdout_annotated.json`)  
**Fixed Evidence Budget:** 10 evidence records  
**Pre-Registered Seed Count:** `seed_k = 3`  

---

## 1. Executive Summary & Aggregate Results

| Evaluation Metric | Method A (FLAT-RRF) | Method B (KG-DET) | Absolute Delta (Δ) | Relative Delta (%) |
| :--- | :---: | :---: | :---: | :---: |
| **Mean Precision@10** | 0.2300 | 0.2100 | -0.0200 | -8.70% |
| **Mean Recall@10** | 0.8000 | 0.7833 | -0.0167 | -2.09% |
| **Complete Bundle Rate** | 0.6000 | 0.6000 | +0.0000 | — |
| **Budget-Feasible Complete Rate** | 0.6667 | 0.6667 | +0.0000 | — |

- **Queries Improved (ΔHits > 0):** 0 / 10
- **Queries Unchanged (ΔHits = 0):** 9 / 10
- **Queries Degraded (ΔHits < 0):** 1 / 10
- **EVALUATION_ONLY Edges Traversed:** 0 (Strict Invariant Verified)

---

## 2. Per-Query Performance Breakdown

| Query ID | Type | Targets | Flat Hits | KG Hits | Flat Recall | KG Recall | ΔHits | ΔRecall | Seeds | Discovered Ev | Hop Depth | Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `HOLDOUT-Q01` | ioc_ipv4 | 4 | 4 | 4 | 1.0000 | 1.0000 | +0 | +0.0000 | 3 | 1 | 2 | UNCHANGED |
| `HOLDOUT-Q02` | ioc_domain | 4 | 4 | 4 | 1.0000 | 1.0000 | +0 | +0.0000 | 3 | 1 | 2 | UNCHANGED |
| `HOLDOUT-Q03` | ioc_sha256 | 2 | 2 | 2 | 1.0000 | 1.0000 | +0 | +0.0000 | 3 | 1 | 3 | UNCHANGED |
| `HOLDOUT-Q04` | attack_subtechnique | 3 | 2 | 2 | 0.6667 | 0.6667 | +0 | +0.0000 | 3 | 1 | 7 | UNCHANGED |
| `HOLDOUT-Q05` | attack_subtechnique | 12 | 4 | 2 | 0.3333 | 0.1667 | -2 | -0.1667 | 3 | 4 | 10 | *DEGRADED* |
| `HOLDOUT-Q06` | threat_actor | 1 | 1 | 1 | 1.0000 | 1.0000 | +0 | +0.0000 | 3 | 5 | 37 | UNCHANGED |
| `HOLDOUT-Q07` | threat_campaign | 1 | 1 | 1 | 1.0000 | 1.0000 | +0 | +0.0000 | 3 | 0 | 0 | UNCHANGED |
| `HOLDOUT-Q08` | cloud_k8s_scenario | 3 | 1 | 1 | 0.3333 | 0.3333 | +0 | +0.0000 | 3 | 0 | 0 | UNCHANGED |
| `HOLDOUT-Q09` | mixed_alert | 2 | 2 | 2 | 1.0000 | 1.0000 | +0 | +0.0000 | 3 | 1 | 3 | UNCHANGED |
| `HOLDOUT-Q10` | narrative_semantic | 3 | 2 | 2 | 0.6667 | 0.6667 | +0 | +0.0000 | 3 | 0 | 0 | UNCHANGED |

---

## 3. Seed Count Sensitivity Analysis (Descriptive)

| Configuration | Mean Precision@10 | Mean Recall@10 | Complete Bundle Rate | Budget-Feasible Complete |
| :--- | :---: | :---: | :---: | :---: |
| **Method A (FLAT-RRF)** | 0.2300 | 0.8000 | 0.6000 | 0.6667 |
| Method B (KG-DET, `seed_k=1`) | 0.2300 | 0.8000 | 0.6000 | 0.6667 |
| **Method B (KG-DET, `seed_k=3` - Primary)** | **0.2100** | **0.7833** | **0.6000** | **0.6667** |
| Method B (KG-DET, `seed_k=5`) | 0.2100 | 0.7833 | 0.6000 | 0.6667 |

---

## 4. Scientific Limitation Statement

This staged comparative evaluation does not constitute an independent test of generalization. The query set belongs to the same broader research workflow and some failure modes were inspected during system design.
