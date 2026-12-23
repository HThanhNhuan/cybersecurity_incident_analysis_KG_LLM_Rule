# Knowledge Graph Topology Audit Report (Phase KG-3.3)

**Project:** Automated Cyber Threat Intelligence Extraction, Entity Resolution, and Hybrid Evidence Retrieval for Detection Engineering (	hesis-cti)  
**Workspace:** C:\\CT502H\\thesis-cti  
**Date of Audit:** October 13, 2026  
**Audited Target:** RuntimeKnowledgeGraph (Physically isolated runtime baseline established in Phase KG-3.2)  
**Evaluation Target:** EvaluationLabelStore (Quarantined benchmark ground-truth labels)

---

## 1. Runtime Graph Summary

Following the physical isolation enforced in Phase KG-3.2, the runtime Knowledge Graph operates completely disjointly from evaluation ground-truth labels. The graph contains exclusively OPERATIONAL and REFERENCE relations and zero EVALUATION_ONLY relations in either its primary edge set or its adjacency indexes.

| Topology Dimension | Value | Architectural Significance |
| :--- | :---: | :--- |
| **Total Runtime Nodes** | **15,418** | Comprehensive catalog of evidence, deterministic canonical entities, and detection rules |
| **Total Runtime Edges** | **6,640** | Traversable deterministic semantic and operational links |
| **OPERATIONAL Edges** | **2,841** | Evidence-to-entity and operational detection mappings |
| **REFERENCE Edges** | **3,799** | Ontological ATT&CK structure (techniques, tactics, analytics) |
| **EVALUATION_ONLY Edges** | **0** | **Physically 0** in runtime graph and adjacencies |
| **Edge Confidence Tier** | **100% DETERMINISTIC** | 6,640 deterministic edges with confidence = 1.0 |
| **Isolated Nodes (Degree = 0)** | **8,245 (53.48%)** | Retained evidence records lacking deterministic canonical links |
| **Connected Components (WCC)** | **9,909** | 8,245 isolated singletons + 1,664 connected components |
| **Largest Connected Component** | **1,663 nodes** | Dense enterprise attack graph core (techniques, actors, evidence) |
| **Quarantined Evaluation Scenarios** | **50** | Stored exclusively in EvaluationLabelStore |
| **Quarantined Evaluation Edges** | **678** | Stored exclusively in EvaluationLabelStore |

---

## 2. Node Type Table

The runtime graph incorporates five distinct node classes representing heterogeneous cyber threat intelligence concepts.

| Node Class | Node Type Enum | Count | Percentage | Epistemological Role |
| :--- | :--- | :---: | :---: | :--- |
| **EvidenceNode** | evidence | 11,539 | 74.84% | Normalized Unified Evidence Records from CTI-REALM, MITRE, and DigitalSide |
| **AnalyticNode** | nalytic | 1,758 | 11.40% | Concrete CAR/Sigma analytics linked to detection strategies |
| **CanonicalEntityNode** | canonical_entity | 1,412 | 9.16% | Resolved threat entities with deterministic multi-source evidence |
| **DetectionStrategyNode** | detection_strategy | 699 | 4.53% | Abstract detection objectives mapped from MITRE STIX |
| **TelemetrySourceNode** | 	elemetry_source | 10 | 0.06% | Telemetry source taxonomy categories (e.g. ksaudit, signinlogs) |
| **Total** | | **15,418** | **100.00%** | |

### Canonical Entities Breakdown by Entity Type (1,412 Nodes)

| Entity Type | Node Count | Description & Examples |
| :--- | :---: | :--- |
| sha256 | 293 | Cryptographic SHA-256 file hashes |
| md5 | 292 | MD5 file hashes |
| sha1 | 292 | SHA-1 file hashes |
| ttack_technique | 200 | MITRE ATT&CK techniques & subtechniques (e.g. T1105, T1059.001) |
| url | 119 | Malicious URLs |
| 	hreat_actor | 103 | Intrusion sets & threat groups (e.g. G0032 Lazarus, G0139 TeamTNT) |
| ipv4 | 64 | Malicious IPv4 addresses |
| domain | 23 | Suspicious and malicious domain names |
| 	ool | 11 | Malicious and dual-use software tools |
| malware | 8 | Malware families |
| ttack_tactic | 6 | MITRE ATT&CK Enterprise tactics (e.g. TA0003 Persistence) |
| cve | 1 | Common Vulnerabilities and Exposures identifiers |
| **Total** | **1,412** | |

---

## 3. Edge Relation Table

All 6,640 edges in the runtime graph belong to the DETERMINISTIC tier (confidence = 1.0).

| Relation Type | Scope | Count | Percentage | Semantic Definition |
| :--- | :--- | :---: | :---: | :--- |
| EVIDENCE_REFERS_TO | OPERATIONAL / REFERENCE | 3,304 | 49.76% | Grounded link from an evidence record to a canonical entity |
| HAS_ANALYTIC | REFERENCE | 1,758 | 26.48% | Links a Detection Strategy to a concrete CAR/Sigma analytic |
| USES | REFERENCE | 1,216 | 18.31% | ATT&CK structural relation: Threat Actor uses Technique / Malware / Tool |
| BELONGS_TO | REFERENCE | 177 | 2.67% | Technique belongs to an ATT&CK Enterprise Tactic |
| DETECTS | REFERENCE | 140 | 2.11% | Detection Strategy detects a specific ATT&CK Technique |
| SUBTECHNIQUE_OF | REFERENCE | 45 | 0.68% | Subtechnique relationship to parent ATT&CK Technique |
| **Total** | | **6,640** | **100.00%** | |

### Edges by Graph Scope

| Graph Scope | Edge Count | Percentage | Traversal Permitted |
| :--- | :---: | :---: | :---: |
| REFERENCE | 3,799 | 57.21% | Yes (Ontological background knowledge) |
| OPERATIONAL | 2,841 | 42.79% | Yes (Direct evidence-to-entity assertions) |
| EVALUATION_ONLY | **0** | **0.00%** | **No (Physically Quarantined in EvaluationLabelStore)** |
| **Total** | **6,640** | **100.00%** | |

---

## 4. Isolated-Node Analysis

A critical finding of this topology audit is that **8,245 out of 15,418 nodes (53.48%)** have a total degree of zero (in-degree = 0 and out-degree = 0).

### Breakdown of Isolated Nodes

| Node Type | Total in Graph | Isolated Count | % of Type Isolated | % of Total Graph |
| :--- | :---: | :---: | :---: | :---: |
| evidence | 11,539 | 8,235 | 71.37% | 53.41% |
| 	elemetry_source | 10 | 10 | 100.00% | 0.06% |
| canonical_entity | 1,412 | 0 | 0.00% | 0.00% |
| detection_strategy | 699 | 0 | 0.00% | 0.00% |
| nalytic | 1,758 | 0 | 0.00% | 0.00% |
| **Total** | **15,418** | **8,245** | — | **53.48%** |

### Breakdown of Isolated Evidence by Source Dataset

| Dataset Source | Total Evidence Records | Isolated Evidence Records | Connected Evidence Records | % Isolated |
| :--- | :---: | :---: | :---: | :---: |
| mitre_attack | 4,820 | 4,357 | 463 | 90.39% |
| digitalside | 5,632 | 3,302 | 2,330 | 58.63% |
| cti_realm | 1,087 | 576 | 511 | 52.99% |
| **Total** | **11,539** | **8,235** | **3,304** | **71.37%** |

### Structural Causes of Node Isolation

1. **Strict Resolution Thresholding (Entity Resolution v1.2.1):**
   In the Entity Resolution pipeline, 3,713 total canonical entities were extracted. Only **1,412 entities** achieved the DETERMINISTIC resolution tier (exact multi-source cross-referencing or authoritative ATT&CK mapping). The remaining **2,266 entities** were classified as NONE (single-source unmatched), and **35 entities** were classified as STRONG (Tier 2). Because the Tier 1 deterministic runtime graph strictly prohibits candidate and unmatched tiers, only evidence records referencing the 1,412 deterministic entities generate EVIDENCE_REFERS_TO edges.
2. **Corpus Evidence Profile:**
   - **MITRE ATT&CK (4,357 isolated):** Most MITRE evidence records in the evidence catalog contain narrative procedural text and subtechnique descriptions that do not contain IoC hashes or explicit cross-source entity matches.
   - **DigitalSide Threat-Intel (3,302 isolated):** Single-source OSINT indicators that lacked corroboration across multiple feeds were assigned 
esolution_strength = NONE and omitted from the deterministic entity baseline.
   - **CTI-REALM (576 isolated):** Scenario evidence items that lack deterministic IoC linkages or reference unmapped techniques.
3. **Physical Quarantine of Benchmark Scenarios (Phase KG-3.2):**
   In BuiltKnowledgeGraph (pre-split), scenario nodes had links to evidence records (HAS_EVIDENCE). Under Phase KG-3.2, all benchmark scenario linkages were moved into EvaluationLabelStore to prevent label leakage. This properly decoupled evaluation ground truth, leaving unlinked evidence nodes with in-degree = 0.
4. **Telemetry Source Isolation (10 nodes):**
   All 148 edges connecting telemetry sources (74 REQUIRES_TELEMETRY and 74 GROUNDED_IN_TELEMETRY) originated from CTI-REALM benchmark scenario files and were scoped as EVALUATION_ONLY. Under physical quarantine, all 148 edges are stored in EvaluationLabelStore. No operational telemetry linkages were defined in Tier 1, leaving all 10 TelemetrySourceNode instances with degree = 0.

### Retention Assessment & Policy
- **Legitimate Retained Corpus Data:** These isolated evidence nodes are **not erroneous data**. They represent the full corpus of 11,539 Unified Evidence Records used for flat hybrid retrieval (BM25 + Dense vector search).
- **Graph Traversal Reachability:** In the current deterministic Tier 1 baseline, these 8,245 nodes are completely unreachable via graph expansion from seeds.
- **Architectural Decision:** These nodes **must remain in the runtime corpus**. Flat retrieval retrieves directly against all evidence records. Future phases—such as Tier 2 STRONG entity inclusion, semantic LLM entity extraction, and operational telemetry mapping—will establish valid operational graph edges to bridge these nodes.

---

## 5. Degree Analysis

The graph displays a directed structure characteristic of knowledge bases with specialized node roles:

| Metric | In-Degree | Out-Degree | Total Degree |
| :--- | :---: | :---: | :---: |
| **Average Degree** | **0.4307** | **0.4307** | **0.8613** |
| **Maximum Degree** | **91** | **27** | **91** |
| **Zero-Degree Nodes** | **12,248 (79.44%)** | **11,144 (72.28%)** | **8,245 (53.48%)** |

- **Zero In-Degree Nodes (12,248):** Composed of 11,539 evidence nodes (which only emit EVIDENCE_REFERS_TO edges and receive 0 incoming edges in the runtime graph) and 709 detection strategies/tactics.
- **Zero Out-Degree Nodes (11,144):** Composed of 8,235 isolated evidence nodes, 1,758 leaf analytic nodes, 10 telemetry sources, and specific canonical entities (e.g. tactics and pure IoC targets).

### Top 20 Highest-Degree Hub Nodes

The highest-degree nodes represent focal convergence points in enterprise cyber defense:

| Rank | Node Identifier | Node Type | In | Out | Total | Entity Display Name |
| :---: | :--- | :--- | :---: | :---: | :---: | :--- |
| 1 | entity:attack_technique:T1105 | canonical_entity | 91 | 0 | **91** | T1105 - Ingress Tool Transfer |
| 2 | entity:attack_technique:T1059.001 | canonical_entity | 70 | 1 | **71** | T1086 - PowerShell |
| 3 | entity:attack_technique:T1059.003 | canonical_entity | 65 | 1 | **66** | T1059.003 - Windows Command Shell |
| 4 | entity:attack_technique:T1083 | canonical_entity | 60 | 1 | **61** | T1083 - File and Directory Discovery |
| 5 | entity:attack_technique:T1566.001 | canonical_entity | 59 | 0 | **59** | T1598.002 - Spearphishing Attachment |
| 6 | entity:attack_technique:T1082 | canonical_entity | 56 | 1 | **57** | T1082 - System Information Discovery |
| 7 | entity:attack_tactic:TA0003 | canonical_entity | 56 | 0 | **56** | TA0003 - Persistence |
| 8 | entity:attack_tactic:TA0005 | canonical_entity | 49 | 0 | **49** | TA0005 - Stealth (Defense Evasion) |
| 9 | entity:attack_tactic:TA0004 | canonical_entity | 46 | 0 | **46** | TA0004 - Privilege Escalation |
| 10 | entity:attack_technique:T1016 | canonical_entity | 43 | 1 | **44** | T1016 - System Network Configuration Discovery |
| 11 | entity:attack_technique:T1033 | canonical_entity | 41 | 1 | **42** | T1033 - System Owner/User Discovery |
| 12 | entity:attack_technique:T1140 | canonical_entity | 40 | 1 | **41** | T1140 - Deobfuscate/Decode Files or Information |
| 13 | entity:attack_technique:T1059.005 | canonical_entity | 39 | 1 | **40** | T1059.005 - Visual Basic |
| 14 | entity:attack_technique:T1078 | canonical_entity | 34 | 3 | **37** | T1078 - Valid Accounts |
| 15 | entity:attack_technique:T1583.001 | canonical_entity | 36 | 1 | **37** | T1584.001 - Domains |
| 16 | entity:attack_technique:T1018 | canonical_entity | 34 | 1 | **35** | T1018 - Remote System Discovery |
| 17 | entity:threat_actor:G0139 | canonical_entity | 11 | 23 | **34** | TeamTNT |
| 18 | entity:threat_actor:G0032 | canonical_entity | 5 | 27 | **32** | Lazarus Group |
| 19 | entity:attack_technique:T1505.003 | canonical_entity | 30 | 1 | **31** | T1100 - Web Shell |
| 20 | entity:threat_actor:G0069 | canonical_entity | 5 | 26 | **31** | MuddyWater |

---

## 6. Connectivity Analysis

Weakly Connected Components (WCC) were computed treating the directed graph as an underlying undirected network:

- **Total Components:** **9,909**
- **Isolated Singletons (Size = 1):** **8,245** (83.21% of components; 53.48% of total nodes)
- **Connected Subgraphs (Size > 1):** **1,664**
- **Largest Connected Component Size:** **1,663 nodes** (10.79% of total nodes)
  - Composition of Largest Component: 874 Evidence Nodes, 352 Analytic Nodes, 130 Detection Strategies, 307 Canonical Entities (techniques, actors, tactics).
  - This component forms the primary enterprise detection backbone.

### Component Size Distribution Summary

| Component Size | Number of Components | Cumulative Nodes | Structure & Characteristics |
| :---: | :---: | :---: | :--- |
| **1** | 8,245 | 8,245 | Isolated evidence singletons (8,235) and telemetry sources (10) |
| **2** | 247 | 494 | Isolated pairs (e.g. 1 Evidence -> 1 Canonical Entity IoC) |
| **3** | 1,058 | 3,174 | Detection triads (1 Detection Strategy -> 2 Analytics, or 2 Evidence -> 1 Entity) |
| **4** | 163 | 652 | Small detection clusters |
| **5** | 108 | 540 | Small multi-evidence entity clusters |
| **6–10** | 81 | 518 | Medium technique/analytic groups |
| **11–50** | 8 | 132 | Actor/Tool clusters (e.g. MuddyWater, TeamTNT subgraphs) |
| **1,663** | 1 | 1,663 | Massive enterprise core connected graph |
| **Total** | **9,909** | **15,418** | |

---

## 7. Explanation: 15,418 Runtime Nodes vs. 3,713 Canonical Entities

A critical point of clarity for thesis presentation is the quantitative distinction between the **3,713 canonical entities** resolved in the Entity Resolution milestone and the **15,418 nodes** present in RuntimeKnowledgeGraph.

They are **not expected to be equal** because they represent fundamentally different architectural layers:

`
[ Entity Resolution Pipeline v1.2.1 ]
Total Extracted Entities: 3,713
├── DETERMINISTIC: 1,412 (100% loaded into Tier 1 KG)
├── STRONG: 35 (Reserved for Tier 2 evaluation)
└── NONE: 2,266 (Single-source unmatched, skipped)

                    │
                    ▼
[ RuntimeKnowledgeGraph v1 (15,418 Nodes) ]
├── EvidenceNode:            11,539 (Full multi-source evidence catalog)
├── AnalyticNode:             1,758 (CAR/Sigma analytics)
├── CanonicalEntityNode:      1,412 (DETERMINISTIC resolved entities only)
├── DetectionStrategyNode:      699 (MITRE STIX detection strategies)
└── TelemetrySourceNode:         10 (Ontological telemetry source taxonomy)
                              ──────
                              15,418 Total Nodes
`

1. **Canonical Entities are only ONE node class:**
   CanonicalEntityNode represents threat concepts (actors, techniques, hashes, IPs, domains). They constitute **1,412 nodes** (9.16%) of the graph.
2. **Deterministic Resolution Thresholding:**
   Of the 3,713 entities in canonical_entities_v1_2.json, only **1,412** met the rigorous DETERMINISTIC resolution criteria. 2,266 single-source unmatched entities (NONE) and 35 strong entities (STRONG) were intentionally excluded from the Tier 1 deterministic baseline.
3. **The Graph Ingests Multi-Layered Cyber Artifacts:**
   - **11,539 Evidence Nodes:** Concrete evidence snippets extracted across CTI-REALM, MITRE Enterprise, and DigitalSide.
   - **1,758 Analytic Nodes & 699 Detection Strategies:** Structural detection engineering rules imported from MITRE STIX 2.1.
   - **10 Telemetry Sources:** Ontological taxonomy nodes for detection correlation.

---

## 8. KG-EVAL-1.1 Post-Isolation Rerun Comparison

To verify that Phase KG-3.2 physical separation introduced zero regressions, regressions in evaluation logic, or deviations from the authoritative baseline, the **KG-EVAL-1.1 evaluation was rerun on the isolated runtime graph**.

The candidate generation strictly utilized runtime-safe inputs (ttack_ids=[], canonical_ids=[]), and EvaluationLabelStore was supplied exclusively to the scorer after candidate assembly.

| Metric | Previous Authoritative (KG-EVAL-1.1) | Post-Isolation Rerun (KG-3.3) | Status |
| :--- | :---: | :---: | :---: |
| **Flat Mean Precision@10** | 0.2300 | 0.2300 | **IDENTICAL** |
| **Flat Mean Recall@10** | 0.8000 | 0.8000 | **IDENTICAL** |
| **KG Mean Precision@10** | 0.2100 | 0.2100 | **IDENTICAL** |
| **KG Mean Recall@10** | 0.7833 | 0.7833 | **IDENTICAL** |
| **Delta Mean Recall@10** | -0.0167 | -0.0167 | **IDENTICAL** |
| **Flat Complete Bundle Rate** | 0.6000 | 0.6000 | **IDENTICAL** |
| **KG Complete Bundle Rate** | 0.6000 | 0.6000 | **IDENTICAL** |
| **Flat Budget Feasible Rate** | 0.6667 | 0.6667 | **IDENTICAL** |
| **KG Budget Feasible Rate** | 0.6667 | 0.6667 | **IDENTICAL** |
| **Improved Queries** | 0 | 0 | **IDENTICAL** |
| **Unchanged Queries** | 9 | 9 | **IDENTICAL** |
| **Degraded Queries** | 1 (HOLDOUT-Q05) | 1 (HOLDOUT-Q05) | **IDENTICAL** |
| **Evaluation Edges Traversed** | **0** | **0** | **IDENTICAL (100% Leakage Barrier)** |

The post-isolation rerun results are **100% IDENTICAL** across all queries and aggregate metrics.

---

## 9. Limitations of Deterministic Tier 1 Knowledge Graph

1. **High Evidence Isolation (71.37% of Evidence Isolated):**
   Because only 1,412 deterministic canonical entities are included, 8,235 evidence records currently lack graph edges. Queries that seed on these unlinked evidence records cannot perform multi-hop graph expansion.
2. **Fixed Unconditional Candidate Displacement (HOLDOUT-Q05):**
   In the deterministic expansion policy (seed_k=3, evidence_budget=10), expanded evidence unconditionally displaces flat candidates at ranks 4–10. In queries like Q05 where flat retrieval had already recovered relevant items at ranks 4–5, unranked graph expansion reduced Recall@10 from 0.8000 to 0.7833.
3. **Absence of Semantic / Scoring Reranking:**
   Current graph expansion appends discovered evidence deterministically without scoring relevance against the query intent.

---

## 10. Next Recommended Phase: KG-4 Adaptive Graph Expansion / Reranking

The empirical and topological findings directly motivate the next research phase:

1. **Adaptive Graph Expansion (KG-4):**
   - Condition expansion on retrieval confidence (e.g., expand only when top-k retrieval entropy is high or indicator overlap is sparse).
   - Dynamically allocate expansion budget rather than fixed displacement.
2. **Cross-Encoder / Semantic Reranking:**
   - Score expanded graph evidence together with flat candidates using a unified semantic cross-encoder before budget truncation.
3. **Tier 2 STRONG Entity Integration:**
   - Incorporate the 35 STRONG entity clusters into graph expansion to evaluate whether high-confidence string similarities bridge isolated evidence components without introducing false-positive drift.
