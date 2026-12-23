# Adaptive Graph Expansion & Joint Reranking (Method D / KG-4A / KG-4A.1)

This document details the design, algorithmic components, evaluation results, and candidate displacement elimination achieved by Phase KG-4A and KG-4A.1.

---

## 1. Problem Statement: Candidate Displacement in Fixed Expansion

In Phase KG-EVAL-1.1 and KG-3.3, deterministic graph expansion (`FIXED-KG-DET`) concatenated expanded graph candidates directly in front of flat retrieval results (`[seeds] + [graph] + [flat_backfill]`). Under a fixed evidence budget ($k=10$), this caused **candidate displacement**:

- On query `HOLDOUT-Q05` (`T1548` abuse of elevation control mechanisms), two-hop expansion retrieved remote graph items with weak query overlap.
- Prepending these items unconditionally pushed two relevant flat retrieval targets (ranks 9 and 10) below the budget cutoff.
- Result: Recall@10 dropped from 0.3333 to 0.1667 on Q05, pulling mean benchmark Recall@10 from 0.8000 down to 0.7833 (Delta Recall@10 = -0.0167).

---

## 2. Algorithmic Architecture: Method D

Phase KG-4A introduced three synergistic components to resolve displacement while enabling targeted graph expansion:

```mermaid
flowchart TD
    FlatSeeds["Top-3 Flat Retrieval Seeds\n(BM25 / Dense / Exact)"] --> TriggerCheck{"AdaptiveExpansionPolicy\n- Exact IOC present? (Skip)\n- Seeds connected in Graph?\n- Composite relational intent?"}
    TriggerCheck -->|Skip| FlatDirect["Direct Flat Retrieval\n(Rerank Top-10)"]
    TriggerCheck -->|Trigger| BFS["Bounded 2-Hop BFS Traversal\n(RuntimeKnowledgeGraph)"]
    BFS --> GraphCandidates["Raw Graph Candidate Nodes"]
    GraphCandidates --> Scorer["GraphCandidateScorer\n- Linear hop penalty (0.15*(hops-1))\n- Query lexical overlap (0.40)\n- Seed rank discount (0.35)\n- Relation priors (0.25)"]
    Scorer --> JointRerank["JointCandidateReranker\n(Pools Flat + Graph Candidates)"]
    FlatDirect --> JointRerank
    JointRerank --> FinalPool["Top-10 Reranked Evidence Bundle\n(Displacement-Protected)"]
```

### 2.1 Adaptive Expansion Policy (`AdaptiveExpansionPolicy`)
1. **Rule 1 (Exact Match Preemption):** If flat retrieval discovers high-confidence exact IOC matches (e.g. IPs, domains, hashes), graph expansion is skipped to prevent distracting from deterministic indicators.
2. **Rule 2 (Graph Disconnection Guard):** If retrieval seeds have zero connectivity in the runtime graph, expansion is skipped immediately, avoiding futile traversal.
3. **Rule 3 (Composite Relational Activation):** Triggered when seeds represent threat actors or techniques with rich graph neighborhoods, indicating composite relational intent.

### 2.2 Graph Candidate Scorer (`GraphCandidateScorer`)
Scores graph-discovered evidence candidates using an additive multi-factor model with a linear hop penalty (**this is strictly NOT exponential $0.7^{\text{hop}}$ distance decay**):

$$S_{graph}(c) = \text{clamp}\left( 0.40 \cdot S_{query} + 0.35 \cdot S_{seed} + 0.25 \cdot P_{relation} - \text{hop\_penalty}, 0, 1 \right)$$

where:
- **$S_{query}$**: Normalized lexical term overlap between query tokens and evidence text ($\min(1.0, \text{overlap} / \min(|\text{tokens}|, 10))$).
- **$S_{seed}$**: Originating retrieval seed authority with rank discount:
  $$S_{seed} = \frac{1}{1 + 0.15 \cdot \max(0, \text{seed\_rank} - 1)}$$
- **$\text{hop\_penalty}$**: Linear distance penalty deducted for hops beyond 1:
  $$\text{hop\_penalty} = 0.15 \cdot \max(0, \text{hops} - 1)$$
- **$P_{relation}$**: Pre-declared, frozen relation relevance priors along the traversal path:
  - `DETECTS` = $1.00$
  - `HAS_ANALYTIC` = $0.95$
  - `SUBTECHNIQUE_OF` = $0.85$
  - `BELONGS_TO` = $0.75$
  - `EVIDENCE_REFERS_TO` = $0.70$
  - `USES` = $0.50$ (broad behavioral fan-out)

### 2.3 Joint Candidate Reranker (`JointCandidateReranker`)
Merges flat and graph candidates into a single pool. A graph candidate can enter the top 10 if and only if its scored relevance strictly exceeds the candidate at rank 10. Items confirmed by both flat search and graph expansion receive `CORROBORATED_FLAT_AND_GRAPH` priority.

---

## 3. Comparative Evaluation Results Across Four Standardized Methods

Evaluated on the 10-query reference development set using runtime-safe inputs (`attack_ids=[]`, `canonical_ids=[]`):

| Evaluation Metric | Method A (FLAT-RRF) | Method B (FIXED-KG-DET) | Method C (ADAPTIVE-KG) | Method D (ADAPTIVE-KG-RERANK) | Delta (D vs A) |
|---|:---:|:---:|:---:|:---:|:---:|
| **Mean Precision@10** | **0.2300** | 0.2100 | 0.2100 | **0.2300** | **+0.0000** |
| **Mean Recall@10** | **0.8000** | 0.7833 | 0.7833 | **0.8000** | **+0.0000** |
| **Mean MRR** | **0.8533** | 0.8533 | 0.8533 | **0.8533** | **+0.0000** |
| **Mean nDCG@10** | **0.7777** | 0.7617 | 0.7617 | **0.7777** | **+0.0000** |
| **Complete Bundle Rate** | **0.6000** | 0.6000 | 0.6000 | **0.6000** | **0.0000** |
| **Budget-Feasible Rate** | **0.6667** | 0.6667 | 0.6667 | **0.6667** | **0.0000** |
| **Degraded Queries** | — | 1 (`HOLDOUT-Q05`) | 1 (`HOLDOUT-Q05`) | **0 (None)** | **-1 Degraded** |

---

## 4. Resolution of the HOLDOUT-Q05 Displacement Defect

- On `HOLDOUT-Q05`, Method B and Method C suffered displacement, dropping target hits to 2/12.
- In **Method D**, `GraphCandidateScorer` scored the 2-hop graph items at ~0.335, while flat items at ranks 9 and 10 held normalized scores of 0.556 and 0.526.
- The joint reranker retained the higher-scoring flat items, while promoting corroborated items (`714df8ae`, `665a8d09`).
- Target hits were restored from 2 to 4, recovering Recall@10 to 0.3333 and reducing degraded queries to **0 across the entire benchmark**.

---

## 5. Frozen Checkpoint

- **Head Commit:** [`26ca441`](file:///C:/CT502H/thesis-cti) (`feat(kg): freeze KG-4A adaptive reranking baseline`)
- **Branch:** `research/kg-4a-frozen-baseline`
- **Regression Suite:** 109 tests passed (100% passing across 10 modules).

---

## 6. Cross-References

- Physical Graph Isolation: [KG_PHYSICAL_ISOLATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_PHYSICAL_ISOLATION.md)
- Strong Linkage Ablation: [KG_STRONG_ABLATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_STRONG_ABLATION.md)
- Methodological Scope: [RETRIEVAL_METHODOLOGY_NOTES.md](file:///C:/CT502H/thesis-cti/docs/02_retrieval/RETRIEVAL_METHODOLOGY_NOTES.md)

