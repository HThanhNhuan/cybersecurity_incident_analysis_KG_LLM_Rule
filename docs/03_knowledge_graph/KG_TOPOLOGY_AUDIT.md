# Knowledge Graph Topology Audit (Phase KG-3.3)

This document records the structural audit, node/edge distributions, and degree properties of the physically isolated `RuntimeKnowledgeGraph`.

---

## 1. Executive Summary & Verification

Conducted in Phase KG-3.3 (October 13, 2026), the topology audit verified that the physical isolation implemented in Phase KG-3.2 remained 100% intact, and characterized the complete structural topology of the runtime graph.

### Baseline Invariant Confirmation:
- **Total Runtime Nodes:** **15,418**
- **Total Runtime Edges:** **6,640**
  - `OPERATIONAL`: **2,841**
  - `REFERENCE`: **3,799**
  - `EVALUATION_ONLY`: **STRICTLY 0**
- **EvaluationLabelStore:** **50** benchmark scenarios, **678** evaluation labels.
- **Edge Confidence Tier:** **100% DETERMINISTIC** (confidence = 1.0).

---

## 2. Node Distribution by Class & Type

The 15,418 nodes in `RuntimeKnowledgeGraph` decompose across five node classes:

| Node Class | Model Type | Count | Percentage | Description |
|---|---|:---:|:---:|---|
| **Evidence** | `EvidenceNode` | 11,539 | 74.84% | Unified evidence records from external threat feeds and reports |
| **Analytic** | `AnalyticNode` | 1,758 | 11.40% | Concrete CAR rules, Sigma analytics, and detection logic |
| **Canonical Entity** | `CanonicalEntityNode` | 1,412 | 9.16% | Resolved deterministic threat entities and observable clusters |
| **Detection Strategy** | `DetectionStrategyNode`| 699 | 4.53% | Abstract MITRE detection strategies |
| **Telemetry Source** | `TelemetrySourceNode` | 10 | 0.06% | Authoritative physical telemetry tables |

### Canonical Entity Breakdown (1,412 Deterministic Entities):
- **Cryptographic Hashes:** `sha256` = 293, `md5` = 292, `sha1` = 292
- **Threat Concepts:** `attack_technique` = 200, `threat_actor` = 103, `tool` = 11, `malware` = 8, `attack_tactic` = 6
- **Network Observables & Vulnerabilities:** `url` = 119, `ipv4` = 64, `domain` = 23, `cve` = 1

---

## 3. Edge Distribution by Relation & Scope

All 6,640 edges in `RuntimeKnowledgeGraph` belong to the `DETERMINISTIC` confidence tier:

| Edge Relation | Graph Scope | Count | Percentage | Epistemological Function |
|---|---|:---:|:---:|---|
| **`EVIDENCE_REFERS_TO`** | `OPERATIONAL` / `REFERENCE` | 3,304 | 49.76% | Grounded links connecting evidence items to canonical entities |
| **`HAS_ANALYTIC`** | `REFERENCE` | 1,758 | 26.48% | Connects Detection Strategies to concrete Analytic rules |
| **`USES`** | `REFERENCE` | 1,216 | 18.31% | ATT&CK Threat Actor uses Technique, Malware, or Tool |
| **`BELONGS_TO`** | `REFERENCE` | 177 | 2.67% | ATT&CK Technique belongs to Enterprise Tactic |
| **`DETECTS`** | `REFERENCE` | 140 | 2.11% | Detection Strategy detects specific Technique |
| **Total Runtime Edges** | — | **6,640** | **100.0%** | **Strictly 0 evaluation edges** |

---

## 4. Post-Isolation Evaluation Rerun

To ensure zero metric divergence following physical isolation, the KG-EVAL-1.1 staged comparative benchmark was rerun on `RuntimeKnowledgeGraph`:

- **Flat Mean Recall@10:** 0.8000 (IDENTICAL to baseline)
- **KG Mean Recall@10:** 0.7833 (IDENTICAL to baseline)
- **Delta Mean Recall@10:** -0.0167 (IDENTICAL to baseline)
- **Complete Bundle Rate:** 0.6000 for both (IDENTICAL to baseline)
- **Evaluation Edges Traversed:** **0** (IDENTICAL to baseline)

The post-isolation rerun confirmed **100% byte-for-byte identical metrics**, establishing that physical isolation introduced zero variance into downstream evaluation.

---

## 5. Cross-References

- Physical Graph Isolation: [KG_PHYSICAL_ISOLATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_PHYSICAL_ISOLATION.md)
- Adaptive Reranking Baseline: [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)
- Strong Linkage Ablation: [KG_STRONG_ABLATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_STRONG_ABLATION.md)

