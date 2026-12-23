# Knowledge Graph Physical Isolation (Phase KG-3.2)

This document details the architectural transition from logical scope filtering to strict physical isolation between runtime expansion graphs and benchmark evaluation stores.

---

## 1. Architectural Motivation

In Phase KG-3.1, operational and evaluation edges coexisted in a single graph structure (`BuiltKnowledgeGraph`), with evaluation leakage prevented via logical scope checks (`is_traversable = False`). While logically sound, this presented risks of accidental traversal or unintended metadata leakage.

Phase KG-3.2 implemented complete physical decoupling, separating the graph into two independent, strongly typed storage containers:

```
                            [KnowledgeGraphBuilder]
                                       |
                +----------------------+----------------------+
                |                                             |
                v                                             v
     [RuntimeKnowledgeGraph]                      [EvaluationLabelStore]
   - 15,418 Nodes                               - 50 Benchmark Scenarios
   - 6,640 Edges                                - 678 Evaluation Edges
     * 2,841 OPERATIONAL                          * EVALUATION_ONLY only
     * 3,799 REFERENCE                          - Accessible ONLY by Scorer
     * STRICTLY 0 EVALUATION_ONLY Edges         - Traversal strictly prohibited
   - Adjacency contains 0 eval edges
   - Consumed by GraphExpansionService
```

---

## 2. Structural & Type Enforcement

1. **Type Boundary in `GraphExpansionService`:**  
   The expansion service signature strictly requires `graph: RuntimeKnowledgeGraph`. Passing `BuiltKnowledgeGraph` or any instance containing `EVALUATION_ONLY` edges fails closed at runtime with a `TypeError`.
2. **Adjacency Index Hygiene:**  
   Both outgoing and incoming adjacency indices within `RuntimeKnowledgeGraph` contain strictly zero evaluation-scoped edges.
3. **Fail-Closed Schema:**  
   `KGEdge.graph_scope` is a mandatory, non-default field. `GraphValidator` directly inspects edge scopes to verify physical isolation.
4. **Candidate Assembly vs. Scorer Isolation:**  
   In evaluation pipelines, candidate assembly consumes exclusively the `RuntimeKnowledgeGraph`. The `EvaluationLabelStore` is provided exclusively to the downstream scorer after candidate bundles are completely constructed and frozen.

---

## 3. Anti-Poisoning Verification

To mathematically prove that benchmark label changes cannot alter runtime graph expansion, a poison integration test was implemented in `tests/test_kg_physical_isolation.py`:

- **Test Name:** `test_evaluation_label_poison_does_not_change_runtime_graph`
- **Methodology:**
  1. Built authoritative baseline `RuntimeKnowledgeGraph` and `EvaluationLabelStore`.
  2. Synthetically mutated and poisoned ground-truth answers in `dataset_answers_stratified_50.jsonl`.
  3. Rebuilt the knowledge graph under the poisoned data.
- **Empirical Findings:**
  - `runtime_baseline.edges == runtime_poisoned.edges` (**100% byte-for-byte identical canonical serialization**).
  - `runtime_baseline.nodes == runtime_poisoned.nodes` (**100% identical node sets**).
  - `eval_baseline.evaluation_edges != eval_poisoned.evaluation_edges` (EvaluationLabelStore captured the mutation inside quarantine).
- **Conclusion:** Benchmark label mutations cannot propagate into runtime candidate generation because evaluation data is physically excluded from `RuntimeKnowledgeGraph`.

---

## 4. Serialized Artifacts & Baseline Counts

Independent artifact bundles serialized in `outputs/`:

- **Runtime Knowledge Graph (`outputs/kg_v1_runtime/`):**
  - `runtime_nodes.jsonl` (SHA-256: `c82a74f25788a72725a51bf315eb6d566f22c873257a856f0fe6edbd9af5553e`)
  - `runtime_edges.jsonl` (SHA-256: `55ab3b257fcd62dd8df3f45bf5000e044c3bdc926ae31fa9d27d3f3cb1c3c3b9`)
  - Nodes: 15,418 | Edges: 6,640 (2,841 `OPERATIONAL`, 3,799 `REFERENCE`, 0 `EVALUATION_ONLY`).
- **Evaluation Label Store (`outputs/kg_eval_labels/`):**
  - `evaluation_labels.jsonl` (SHA-256: `eb29f43431d8c5fc9e3f218dfb8de3d060577a64eae25471748d35e4a0680fb1`)
  - Scenarios: 50 | Evaluation Edges: 678 (`EVALUATION_ONLY`).

---

## 5. Cross-References

- Graph Foundations: [KG_FOUNDATION.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_FOUNDATION.md)
- Post-Isolation Topology Audit: [KG_TOPOLOGY_AUDIT.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_TOPOLOGY_AUDIT.md)
- Adaptive Expansion Baseline: [KG_ADAPTIVE_RERANKING.md](file:///C:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)

