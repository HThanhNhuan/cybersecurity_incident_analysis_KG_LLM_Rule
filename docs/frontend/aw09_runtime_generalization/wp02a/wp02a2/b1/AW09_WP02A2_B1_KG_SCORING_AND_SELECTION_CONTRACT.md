# AW09-WP02A.2-B1 — KG Scoring, Quarantine & Selection Contract

**Document ID:** `AW09_WP02A2_B1_KG_SCORING_AND_SELECTION_CONTRACT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. Scientific Disclaimer on Scoring & Weights

- The fusion weights (`0.40` semantic similarity, `0.25` graph relevance, `0.20` source reliability, `0.15` observable match) and `round(path_confidence / max(1, hop), 4)` bottleneck formula represent **unoptimized operational engineering heuristics**, not empirically tuned hyperparameters.
- `max_supporting_evidence = 10` remains locked with **zero reserved slots for KG evidence**: KG candidates compete strictly on unified score after protected `exact_match` flat anchors are secured. When KG candidates are uncompetitive or absent, genuine zero KG contribution (`KG_ONLY = 0`, `DUAL_ORIGIN = 0`) is preserved.

---

## 2. Stage 5 — Runtime KG Traversal & Quarantine Contract (`B0-F03`, `B0-F05`)

1. **Quarantine Policy Enforcement:**
   - [`TraversalPolicy`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/traversal_policy.py) defines `quarantine_benchmark_scenarios_without_origin: bool = True`.
   - When `origin_scenario_id is None` (prospective/runtime runs without explicit scenario exclusion scope), [`GraphExpansionService.expand`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/graph_expansion_service.py) rejects traversal of any `BENCHMARK_SCENARIO` node (including scenario seeds) as well as any `EvidenceNode` marked `benchmark_ground_truth` or `EVALUATION_ONLY`.
   - `origin_scenario_id` is never fabricated, and no unauthorized seed enrichment is added to `seed_evidence_ids`.
2. **Quarantine Audit Telemetry:**
   - Stage 5 emits `quarantine_audit`:
     - `origin_scenario_id`, `quarantine_benchmark_scenarios_without_origin`,
     - `scenario_nodes_in_graph`, `eval_edges_in_graph`, `benchmark_gt_evidence_nodes_in_graph`,
     - `physically_isolated_runtime_graph = (scenario_nodes_in_graph == 0 and eval_edges_in_graph == 0 and benchmark_gt_evidence_nodes_in_graph == 0)`.
   - On the offline representative dev runtime graph (`case_01_powershell_encoded.json`), `scenario_nodes_in_graph = 0` and `eval_edges_in_graph = 0`, while `benchmark_gt_evidence_nodes_in_graph = 218`, so Stage 5 blocks benchmark evidence during expansion and honestly marks `physically_isolated_runtime_graph = False`, `prospective_quarantine_status = "INELIGIBLE_PROHIBITED_SCENARIO_OR_EVAL_MATERIAL"`, and `prospective_evaluation_eligible = False`.
3. **Structured Path Provenance (`evidence_path_metadata`):**
   - BFS tracks level-by-level optimal state per reachable node using a total order: `(hop_count ascending, -bottleneck_confidence ascending, deterministic_path_key ascending)`.
   - Both `evidence_path_metadata` and `traversed_edge_hops` are returned inside `ExpansionResult.expansion_stats` and forwarded into Stage 6 fusion.

---

## 3. Stage 6 — Bottleneck Graph Scoring & Normalization (`B0-F05`)

- Implemented in [`EvidenceFusionService`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py):
  - For every `GRAPH_DISCOVERED` and `DUAL` candidate, Stage 6 resolves structured chain paths either from `expansion_stats["evidence_path_metadata"]` or direct BFS over valid structured `traversed_edges`.
  - Computes:
    $$\text{path\_confidence} = \min_{e \in \text{path}} \text{confidence}(e), \qquad \text{graph\_relevance\_score} = \text{round}\!\left(\frac{\text{path\_confidence}}{\max(1, \text{hop})}, 4\right)$$
  - Multi-path tie-breaking chooses: (1) minimum `hop`, (2) maximum `path_confidence`, (3) lexicographically smallest deterministic `path_key`.
  - **No string-arrow parsing:** Textual `path_explanations` (`"->"` / `"<-"`) are never parsed to infer hop depth; if no structured path chain exists, `graph_relevance_score` stays `0.0`.
- **ScoreNormalizer Behavior ([`score_normalizer.py`](file:///c:/CT502H/thesis-cti/backend/fusion/score_normalizer.py)):**
  - Verified unmodified: `normalize_graph_score` clamps values directly to `[0.0, 1.0]` (`None -> 0.0`) without dividing by zero or distorting all-equal candidate batches.

---

## 4. Stage 6 & 7 — Anchor Protection, Budgets & Connected Graph Context (`B0-F06`, `B0-F07`)

1. **Exact-Match Anchor Protection & Displacement Ledger:**
   - Eligible flat `exact_match` anchors are protected before remaining score competition.
   - If eligible protected anchors exceed `max_supporting_evidence` (`10`), overflow anchors are recorded as `EXACT_MATCH_ANCHOR_OVER_BUDGET`; remaining non-anchor candidates displaced by anchors are logged as `DISPLACED_BY_PROTECTED_EXACT_MATCH_ANCHOR`; remaining candidates below cutoff are logged as `BELOW_FUSION_BUDGET_CUTOFF`.
2. **Bounded Graph Context (`25 -> 12` / `4000` chars / `32000` total):**
   - Stage 6 caps valid connected graph triples at `max_graph_context_edges = 25`, rejecting edges without valid endpoints (`DISCONNECTED_OR_INCOMPLETE_PATH`, `INCOMPLETE_MISSING_NODE_PROVENANCE`, `MAX_GRAPH_CONTEXT_EDGES_CAP`).
   - Stage 7 [`DetectionContextAssembler`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py) selects up to `max_graph_context_items = 12` triples (`max_graph_context_chars = 4000`), automatically pruning any edge whose endpoint evidence was dropped by Stage 7 evidence pruning (`DISCONNECTED_GRAPH_EDGE`), and enforces `max_context_chars = 32000` against exact JSON-escaped/indented prompt serialization (`ensure_ascii=False`).
3. **Representative Offline Case (`case_01_powershell_encoded.json`):**
   - `flat_arm`: `49` pooled candidates -> `10` `FLAT_ONLY` selected -> `0` triples.
   - `kg_arm`: `63` pooled candidates (`50` `FLAT_ONLY` + `14` `KG_ONLY` discovered) -> `10` selected (`9` `FLAT_ONLY` + `1` `KG_ONLY` `26553ac7-eab9-50da-9559-28fea3906d1f`), `19` Method D triples selected in Stage 6 -> `10` connected triples injected into Stage 7 `graph_context` and verified serialized at Stage 8.
