> [!NOTE] Historical Protocol Record
> Initial KG-EVAL-1 was superseded. Authoritative executed evaluation is KG-EVAL-1.1.

# KG-EVAL-1: Staged Comparative Evaluation Protocol

**Experiment Name:** KG-EVAL-1: Staged Comparative Evaluation  
**Date of Registration:** October 09, 2026  
**Document Classification:** Pre-Registered Experimental Evaluation Protocol  
**Working Directory:** `C:\CT502H\thesis-cti`  
**Evaluation Status:** Protocol Frozen Before Scoring

---

## 1. Research Question and Scientific Label

### Research Question

> Does bounded traversal over the `OPERATIONAL` + `REFERENCE` Knowledge Graph recover additional relevant evidence for detection-engineering bundles compared with the frozen flat Retrieval v1.1 baseline?

### Scientific Classification & Scope

- **Classification:** Staged comparative evaluation on the human-adjudicated 10-query holdout set (`outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json`).
- **Explicit Limitation:** This evaluation is **NOT** an independent or blind test of generalization. The 10-query staged validation set belongs to the same research workflow and specific failure modes (e.g., `HOLDOUT-Q08` cloud K8s bundle fracture) were inspected during earlier system design.
- **Hypothesis:** Bounded relational traversal from top-ranked retrieval seeds over deterministic, traversable Knowledge Graph edges can bridge relational gaps (e.g., scenario $\leftrightarrow$ technique $\leftrightarrow$ telemetry requirement $\leftrightarrow$ evidence) that flat rank fusion cannot assemble within top-K retrieval.
- **Integrity Rule:** No Label-Informed Tuning. Traversal hyperparameters and candidate selection policies are frozen before evaluation metrics are calculated.

---

## 2. Pre-Defined Methods

To ensure experimental rigor and eliminate post-hoc selection bias, evaluation methods are fixed prior to scoring:

| Method ID    | Method Name           | Description                                                                                                                                                                                                                     | Graph Access                                                                        |  Candidate Budget   |
| :----------- | :-------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :---------------------------------------------------------------------------------- | :-----------------: |
| **Method A** | **FLAT-RRF**          | Frozen Retrieval v1.1 Hybrid Reciprocal Rank Fusion baseline (Ablation E, $k=60$). Evaluates the top-10 unique evidence records returned by flat retrieval.                                                                     | None (Flat Retrieval Only)                                                          | 10 Evidence Records |
| **Method B** | **KG-DET**            | Primary evaluation method. Retrieves top-$k$ seeds via frozen Method E, then executes bounded BFS expansion over the Knowledge Graph using strictly `OPERATIONAL` and `REFERENCE` edges under Tier 1 `DETERMINISTIC` relations. | `GraphScope.OPERATIONAL`<br>`GraphScope.REFERENCE`<br>(Tier 1 `DETERMINISTIC` Only) | 10 Evidence Records |
| **Method O** | **ORACLE-EVAL-GRAPH** | _Optional Diagnostic Upper Bound Only._ Traverses all scopes including `GraphScope.EVALUATION_ONLY`. Strictly excluded from primary comparative performance claims. (Omitted from main A-vs-B evaluation).                      | All Scopes (Diagnostic)                                                             | 10 Evidence Records |

---

## 3. Pre-Registered KG Expansion Policy

The traversal policy utilizes the existing verified default parameters from `backend/graph/expansion/traversal_policy.py` without optimization against the 10 staged queries:

- **`max_hops`:** `2` (maximum path distance from seed nodes)
- **`max_expanded_nodes`:** `50` (global traversal node budget)
- **`max_expanded_edges`:** `100` (global traversal edge budget)
- **`allowed_confidence_tiers`:** `{EdgeConfidenceTier.DETERMINISTIC}` (strictly Tier 1 deterministic relations; no candidate or heuristic edges)
- **`allowed_scopes`:** `{GraphScope.OPERATIONAL, GraphScope.REFERENCE}` (strictly operational observations and reference taxonomies)
- **`allowed_relations`:** `None` (all valid operational and reference relations permitted)
- **Directional Rules:**
  - `allow_forward`: `True` (`EVIDENCE_REFERS_TO`, `BELONGS_TO`, `SUBTECHNIQUE_OF`, `USES`, `DETECTS`, `HAS_ANALYTIC`)
  - `allow_reverse_detects`: `True` (`Technique <- DETECTS - DetectionStrategy`)
  - `allow_reverse_subtechnique`: `True` (`ParentTechnique <- SUBTECHNIQUE_OF - Subtechnique`)
  - `allow_reverse_evidence_refers_to`: `True` (`CanonicalEntity <- EVIDENCE_REFERS_TO - EvidenceNode`)
  - `allow_reverse_uses`: `False` (strictly blocked by default to prevent explosive threat-actor fan-out)
- **`reverse_evidence_budget`:** `20` (maximum evidence nodes discoverable via reverse entity referral)
- **`origin_scenario_id`:** `None` (strictly set to `None` during evaluation to ensure zero ground-truth scenario leakage)

---

## 4. Seed Selection and Candidate Assembly Policy

### Seed Policy

- **Source of Seeds:** Seeds are derived strictly from the ranked output of frozen flat Retrieval v1.1 (Method E - Hybrid RRF).
- **Prohibited Information:** Expected target IDs, expected attack IDs, adjudication notes, benchmark scenario relations, and ground-truth answer records are strictly prohibited from influencing seed selection.
- **Pre-Registered Primary Parameter:** `seed_k = 3`.
  - _Rationale:_ Selecting the top 3 retrieval entry points provides multiple distinct grounding anchors while leaving up to 7 slots in the fixed evidence budget for graph-expanded discovery.
- **Sensitivity Analysis (Descriptive Only):** For robustness reporting, variations at `seed_k = 1` and `seed_k = 5` will be tabulated as secondary descriptive sensitivity metrics, without altering the pre-registered primary comparison at `seed_k = 3`.

### Candidate Assembly & Deterministic Ordering Rule

To guarantee a fair comparison against `FLAT-RRF` (which produces 10 evidence records):

1. **Fixed Evidence Budget:** The candidate bundle must contain at most **10 unique evidence records**.
2. **Contextual Node Separation:** Non-evidence nodes discovered during traversal (such as `CanonicalEntityNode`, `AnalyticNode`, `DetectionStrategyNode`) provide context and explainable transition paths but do NOT consume evidence budget slots.
3. **Assembly Pipeline:**
   - **Step 1 (Seeds):** Insert the top `seed_k` retrieved evidence records in their original retrieval rank order.
   - **Step 2 (Graph Expansion):** Traverse the Knowledge Graph from these seeds using `GraphExpansionService`. Discovered `EvidenceNode` instances are appended in their deterministic BFS discovery order, skipping any evidence IDs already present in the bundle.
   - **Step 3 (Backfill):** If the candidate bundle contains fewer than 10 evidence records, backfill remaining slots from the remaining flat retrieval results (`ranks seed_k+1` to `10`) in their original retrieval order.
   - **Step 4 (Budget Truncation):** Truncate the candidate evidence list at exactly the budget limit (`evidence_budget = 10`).

---

## 5. Evaluation Metrics

All metrics are evaluated against the human-adjudicated ground-truth `target_evidence_ids` in `outputs/retrieval_v1_1/pilot_retrieval_holdout_annotated.json`:

### Primary Evidence Retrieval Metrics (Exact Evidence IDs)

- **Target Hits:** Number of unique relevant target evidence records recovered in top-10.
  - $\text{Hits}_{\text{flat}}$, $\text{Hits}_{\text{kg}}$
- **Precision@10:**
  $$\text{Precision@10} = \frac{\text{Target Hits}}{10}$$
- **Recall@10:**
  $$\text{Recall@10} = \frac{\text{Target Hits}}{|\text{Ground Truth Targets}|}$$
- **Target Gain (Count):**
  $$\Delta \text{Hits} = \text{Hits}_{\text{kg}} - \text{Hits}_{\text{flat}}$$
- **Target Gain (Recall):**
  $$\Delta \text{Recall@10} = \text{Recall@10}_{\text{kg}} - \text{Recall@10}_{\text{flat}}$$

### Secondary Bundle-Completeness Metrics

- **Bundle Target Coverage:** Fraction of ground-truth evidence records recovered:
  $$\text{Bundle Target Coverage} = \frac{\text{Hits}}{|\text{Ground Truth Targets}|}$$
  _(Explicit note: On this exact-ID label schema, Bundle Target Coverage is numerically identical to Recall@10)._
- **Complete Bundle Rate:** Fraction of queries where 100% of ground-truth target evidence IDs are recovered in the candidate bundle:
  $$\text{Complete Bundle} = \mathbb{I}(\text{Hits} == |\text{Ground Truth Targets}|)$$
  $$\text{Complete Bundle Rate} = \frac{1}{|Q|} \sum_{q \in Q} \text{Complete Bundle}_q$$
- **Budget-Feasible Complete Bundle Rate:** Fraction of queries where complete bundle recovery is mathematically possible under a fixed budget of 10:
  $$\text{Eligible Queries} = \{q \in Q \mid |\text{Ground Truth Targets}_q| \le 10\}$$
  $$\text{Budget-Feasible Complete Bundle Rate} = \frac{1}{|\text{Eligible Queries}|} \sum_{q \in \text{Eligible Queries}} \text{Complete Bundle}_q$$
  _(Explicit note: `HOLDOUT-Q05` has 12 annotated targets; therefore, under `budget=10`, its maximum possible recall is $10/12 \approx 0.8333$ and complete bundle recovery is mathematically impossible)._

### Traversal and Isolation Diagnostics

- `retrieval_seed_count`: Number of seeds passed to expansion.
- `expanded_node_count`: Total nodes discovered in BFS.
- `expanded_evidence_count`: Total evidence nodes discovered.
- `expanded_reference_node_count`: Reference/context nodes discovered.
- `evaluation_only_edges_traversed`: Count of `EVALUATION_ONLY` edges traversed (MUST BE EXACTLY 0).
- `blocked_evaluation_only`: Count of evaluation edges blocked by policy.
- `blocked_cross_scenario`: Count of cross-scenario edges blocked.
- `blocked_tier`: Count of non-deterministic edges blocked.
- `max_hop_depth_reached`: Maximum BFS hop depth reached.

---

## 6. Anti-Leakage Protocol & Architectural Safeguards

1. **Strict Scorer / Runtime Separation:** Ground-truth targets (`target_evidence_ids`) are passed exclusively to the evaluation scorer AFTER candidate bundles have been completely assembled.
2. **Zero Ground-Truth Graph Traversal:** No edge possessing `GraphScope.EVALUATION_ONLY` is traversed (`is_traversable = False`). Every edge encountered during traversal must satisfy `assert edge.graph_scope != GraphScope.EVALUATION_ONLY`.
3. **No Ground-Truth Scenario Injection:** `origin_scenario_id` is set to `None` to prevent the evaluator from leaking the scenario identity into the traversal policy.
4. **Label Poisoning Invariance Test:** Evaluator unit tests must verify that mutating ground-truth labels has zero effect on generated candidate evidence bundles.

---

## 7. Artifact Specifications

Evaluation outputs are generated into `outputs/kg_eval_1/` (superseded) and `outputs/kg_eval_1_1/` (authoritative):

- `kg_eval_protocol_snapshot.json`: Machine-readable snapshot of this protocol and configuration.
- `kg_eval_per_query.json`: Full per-query candidate lists, hit ranks, explanations, and traversal statistics.
- `kg_eval_metrics.json`: Aggregated metrics comparing Method A (`FLAT-RRF`) vs. Method B (`KG-DET`).
- `kg_eval_report.md`: Structured scientific report documenting findings, deltas, and per-query breakdown.
- `kg_eval_error_analysis.md`: Query-by-query error analysis explaining improvements, unchanged queries, and regressions.

---

## 8. KG-EVAL-1.1 Protocol Amendment

### 8.1 Methodological Defect in KG-EVAL-1 and Superseded Status

During post-run review of the initial KG-EVAL-1 evaluation run, a methodological defect was identified in candidate generation: `kg_staged_evaluator.py` passed benchmark evaluation metadata (`expected_attack_ids` and `expected_target_entities`) into the retriever's `retrieve()` call (`attack_ids=attack_ids, canonical_ids=canonical_ids`).

While graph traversal itself strictly adhered to scope isolation (`GraphScope.EVALUATION_ONLY` edges were never traversed), providing expected ATT&CK techniques and target entities to the candidate retrieval stage allowed evaluation-time label information to influence candidate pool generation. Consequently:

- The initial **KG-EVAL-1 run is SUPERSEDED AND INVALID FOR THESIS CLAIMS**.
- Its results are archived in `outputs/kg_eval_1/SUPERSEDED.md`.
- All authoritative evaluation claims are governed exclusively by Phase **KG-EVAL-1.1**.

### 8.2 Strict Runtime-Safe Candidate Generation Invariant

Under KG-EVAL-1.1, retrieval candidate generation is strictly restricted to runtime-safe inputs:

- Allowed runtime inputs: `query_text` and explicit query/ticket `observables` (IOCs).
- Explicit barrier: `attack_ids=[]` and `canonical_ids=[]` are explicitly passed to all retrieval calls.
- Evaluation metadata (`expected_attack_ids`, `expected_target_entities`, `target_evidence_ids`, `manual_review`, adjudication notes) must NEVER be passed to any candidate generation function.
- Scorer labels (`target_evidence_ids`) are consumed strictly AFTER candidate evidence bundles have been completely assembled and frozen.
- Every candidate bundle records a `retrieval_runtime_inputs` provenance audit object confirming that `attack_ids_passed: []` and `canonical_ids_passed: []`.

### 8.3 Unchanged Traversal Configuration & Scientific Framing

The original traversal configuration and evaluation parameters remain strictly unchanged:

- `seed_k = 3` remains the pre-registered primary seed configuration.
- Fixed evidence budget = 10 items.
- Traversal policy: `max_hops = 2`, `allowed_scopes = {OPERATIONAL, REFERENCE}`, `disallowed_scopes = {EVALUATION_ONLY}`.
- Candidate assembly priority: `[Seeds (k)] -> [Discovered Evidence (deterministic BFS)] -> [Flat Backfill]`.
- This remains a staged comparative evaluation on the 10-query adjudicated set, NOT an independent blind test of generalization.
