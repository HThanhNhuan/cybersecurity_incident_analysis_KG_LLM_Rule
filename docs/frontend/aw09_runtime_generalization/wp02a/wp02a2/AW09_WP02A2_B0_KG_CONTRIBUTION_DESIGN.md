# AW09-WP02A.2-B0 — KG Contribution & Paired Arm Isolation Design

**Document ID:** `AW09_WP02A2_B0_KG_CONTRIBUTION_DESIGN.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B0`  
**Execution Mode:** DESIGN ONLY (No production edits)

---

## 1. Design Objective

Ensure that when `generation_architecture == "KG_ASSISTED"` is executed on a ticket whose Knowledge Graph neighborhood yields valid, non-leaking (`graph_scope != EVALUATION_ONLY`) evidence or relational paths:
1. Relevant KG-discovered evidence (`GRAPH_DISCOVERED` / `DUAL`) competes cleanly in Stage 6 fusion using **principled, graph-derived relevance signals** rather than artificial scoreless suppression (`0.0`) OR unprincipled quota forcing that degrades detection quality.
2. Bounded, prioritized, runtime-safe KG relational triples (`graph_context`) flow cleanly from Stage 6 (`EvidenceBundle.graph_context`) into Stage 7 (`DetectionGenerationContext.graph_context`) and Stage 8 (`<UNTRUSTED_SECURITY_DATA>`).
3. Paired `FLAT_RETRIEVAL_NO_KG` vs `KG_ASSISTED` experiments maintain **strict treatment purity** (no arm/telemetry leakage into prompt JSON, no shared-cache bleed, and clean fallback when KG yields zero relevant discoveries).

---

## 2. Critical Evaluation of `WP02A.0` Candidate Parameters (`CHG-05`, `CHG-06`)

Before finalizing `WP02A.2`, every candidate heuristic from [`AW09_WP02A0_KG_CONTEXT_CONTRACT_DESIGN.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/design/AW09_WP02A0_KG_CONTEXT_CONTRACT_DESIGN.md#L40-L61) was evaluated mathematically against [`EvidenceFusionConfig`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py#L46-L78) and [`KGEdge`](file:///c:/CT502H/thesis-cti/backend/graph/graph_schema.py#L325-L401):

| `WP02A.0` Proposal | Evaluation & Mathematical Reality | `WP02A.2-B0` Design Decision |
|---|---|---|
| Preserve fusion weights `w_retrieval=0.40, w_graph=0.25, w_source=0.20, w_ticket=0.15` | Scientifically sound; matches `fusion_config.py` defaults and thesis documentation without benchmark overfitting. | **ADOPT UNCHANGED.** |
| Set `graph_relevance_score = round(edge_conf / max(1, hop), 4)` | `KGEdge.confidence` is schema-validated (`1.0` for `DETERMINISTIC`, `< 1.0` for `STRONG`). Computing path confidence divided by shortest hop depth gives `1.0` at 1-hop deterministic, `0.5` at 2-hop deterministic. However, `WP02A.0` omitted updating `DUAL` candidates and omitted fixing hardcoded `hop=1` on `traversed_edges`. | **REFINE:** Compute min-hop path confidence `path_conf / max(1, hop)` where `path_conf` = product (or min) of `KGEdge.confidence` along shortest BFS path; apply to **both `GRAPH_DISCOVERED` and `DUAL`** items; preserve exact BFS `hop` in `ExpansionResult` & `GraphContextItem`. |
| Unconditional slot reservation (`max_kg_discovered_slots = 3` within `max_supporting_evidence = 10`) | **Risk Identified (Displacement Hazard):** Let a `FLAT` rank-10 item have score `~0.42–0.46` (`0.40*0.526 + 0.20*0.85 + 0.15*0.30`). A 1-hop `DETERMINISTIC` KG item with strong source/ticket alignment scores `0.25*1.0 + 0.20*0.85 + 0.15*0.40 = 0.48` and enters top-10 **naturally on score alone**. Conversely, an off-topic 2-hop KG item scores `0.25*0.5 + 0.20*0.70 + 0.15*0.0 = 0.265`. Forcing up to `3` slots unconditionally would **displace valid rank 8–10 flat evidence with low-relevance `0.265` 2-hop items** merely to force non-zero KG counts! | **REJECT UNCONDITIONAL RESERVATION -> REPLACE WITH RELEVANCE-GATED UNIFIED RANKING (Default) + BOUNDED GUARDED SLOT OPTION:** Primary selection uses unified `final_fusion_score` now that `graph_relevance_score` is fixed for `GRAPH_DISCOVERED` & `DUAL`. If a bounded reservation mode is enabled for sensitivity testing, require BOTH (a) `top_k_flat_anchors = 5` / exact-match non-displacement AND (b) `S_ticket > 0` or `technique_overlap` with `min_kg_fusion_score >= 0.40`. |
| Bundle cap `10` (`max_supporting_evidence`) vs Context cap `20` (`max_evidence_items`) | `EvidenceFusionService` truncates to `10` before `DetectionContextAssembler` runs (`max_evidence_items=20`), so slots `11–20` are unreachable today. | **REFINE EXPLICITLY:** Keep `max_supporting_evidence = 10` as documented default for regression continuity, OR raise bundle cap cleanly (`max_supporting_evidence = 12` configurable in `EvidenceFusionConfig`) while capping `CONTEXT_BUILT` deterministically by char budget (`max_context_chars = 32000`). Keeping `max_supporting_evidence = 10` as default avoids baseline drift while allowing KG discoveries that score `>= flat[9]` (plus `DUAL` boosts) to enter cleanly. |
| `max_graph_context_items = 12`, `max_graph_context_chars = 4000` inside `32000` total chars | Reasonable (`~1000` tokens, `< 12.5%` of `32k` prompt budget), leaving generous headroom for `evidence_items` and `ticket`. Note `EvidenceFusionService:482-510` currently does NOT cap `traversed_edges` at `max_graph_context_edges=25` either! | **ADOPT WITH PRIORITIZATION & UNIFORM CAPS:** Enforce `max_graph_context_edges = 25` across **both** `METHOD_D_TRAVERSAL` (prioritized by shortest `hop`, `-confidence`, and connectivity to selected evidence) and `LOCAL_SUPPORTING_CONTEXT` in Stage 6; in Stage 7 enforce `max_graph_context_items = 12` and `max_graph_context_chars = 4000` (prioritizing edges connected to `included_evidence_ids`, `grounded_attacks`, or `grounded_entities`). |

---

## 3. Detailed Stage-by-Stage KG Contribution Design

### 3.1 Stage 5 (`GraphExpansionService` + `GenerationWorkflowService`)
1. **`ExpansionResult` Enrichment (Additive & Backward-Compatible):**
   - Preserve exact BFS traversal rules, `TraversalPolicy`, `GraphScope.EVALUATION_ONLY` exclusion, and `blocked_stats`.
   - Record deterministic per-node shortest `hop` depth and bottleneck path confidence (`min_edge_confidence` or `product_edge_confidence` bounded in `(0.0, 1.0]`) inside `expansion_stats` (e.g., `node_hop_map`, `node_path_confidence_map`, `traversed_edge_hops`) so downstream `EvidenceFusionService` never has to guess `hop` by counting `->` substrings (`evidence_fusion_service.py:314`).
2. **Seed Enrichment Option (`GenerationWorkflowService`):**
   - Continue seeding from Stage 4 `seed_evidence_ids`; optionally record grounded `attack_techniques` / `canonical_entity_id` seed candidates cleanly in Stage 5 metadata while keeping `TraversalPolicy` (`max_hops=2`, `DETERMINISTIC` tier) unchanged unless configured.
   - Re-label Stage 5 `generation_architecture`: Stage 5 records `kg_expanded = True/False`; true KG contribution is determined across Stages 5–8 lineage rather than conflating traversal with prompt exposure.

### 3.2 Stage 6 (`EvidenceFusionService.fuse()`)
1. **True Shortest-Hop & Confidence Attribution:**
   - When ingesting `discovered_evidence_ids` (and matching against `traversed_edges` / `expansion_stats`), compute shortest `hop >= 1` and path confidence `path_conf` from `KGEdge.confidence` (`1.0` for `DETERMINISTIC`, `< 1.0` for `STRONG`).
   - Set `graph_relevance_score = round(path_conf / max(1, hop), 4)` for **both** `CandidateOrigin.GRAPH_DISCOVERED` and `CandidateOrigin.DUAL` items (`evidence_fusion_service.py:317-346`), preserving `graph_path`, `graph_hops`, and unique `graph_relations`.
   - Ensure `DUAL` items retain their original `retrieval_score` / `retrieval_rank` AND gain `component_graph = 0.25 * graph_relevance_score`.
2. **Score-Based Competition & Exclusion Telemetry:**
   - Sort unified `fused_items` by `(-final_fusion_score, retrieval_rank_or_999, evidence_id)`.
   - Record per-candidate exclusion diagnostics in `bundle.fusion_metadata["excluded_candidates"]` (every pooled item not in `supporting_evidence` gets an explicit reason code: `BELOW_FUSION_BUDGET_CUTOFF`, `BELOW_KG_RELEVANCE_FLOOR`, etc.) and origin summary counts (`pooled_by_origin`, `selected_by_origin`).
3. **Bounded, True-Hop `bundle.graph_context`:**
   - Replace hardcoded `hop=1` (`evidence_fusion_service.py:502`) with real traversal `hop` from Stage 5.
   - Apply `max_graph_context_edges = 25` across **combined** `METHOD_D_TRAVERSAL` + `LOCAL_SUPPORTING_CONTEXT`, sorting `METHOD_D_TRAVERSAL` edges connected to `selected_evidence_ids` first, then lowest `hop`, highest `confidence`, deterministic `(source_node_id, relation_type, target_node_id)`.

### 3.3 Stage 7 (`DetectionContextAssembler` + `GenerationWorkflowService`)
1. **Add `ContextGraphPathItem` & `DetectionGenerationContext.graph_context`:**
   - Define `ContextGraphPathItem(source_node_id, relation_type, target_node_id, hop, confidence_tier, context_origin)` (`extra="forbid"`, rejecting `EVALUATION_ONLY`).
   - Populate up to `max_graph_context_items = 12` (and `<= max_graph_context_chars = 4000`), prioritizing edges incident to retained `evidence_items` (`evidence:<eid>`), `grounded_attacks`, or `grounded_entities` (eliminating unanchored graph noise).
   - Enrich `ContextEvidenceItem` with optional compact `graph_hops: Optional[int]` and `graph_relevance_score: Optional[float]` (keeping existing `candidate_origin` and `provenance_summary`).
2. **Pruning & Exclusion Diagnostics:**
   - Update `_run_pruning_pass()` to prune lowest-priority `graph_context` edges alongside `evidence_items` if `len(context.model_dump_json()) > max_context_chars`, recording exact dropped `evidence_id`s and edge keys with explicit `CONTEXT_EXCLUDED` reasons (`CHAR_BUDGET_PRUNED`, `MAX_EVIDENCE_ITEMS_CAP`, `MAX_GRAPH_CONTEXT_ITEMS_CAP`).
   - Fix `GenerationWorkflowService` L1093–1094 to read `ctx.context_truncation_diagnostics` and serialized `DetectionContextBudget.model_dump()` cleanly.
   - Replace `"~{est_tokens} tokens"` heuristic conflation with explicit dual fields: `estimated_tokens_char_div_4: int` (heuristic length estimate) and `context_serialized_chars: int`.

---

## 4. Strict Paired `FLAT_RETRIEVAL_NO_KG` vs `KG_ASSISTED` Treatment Isolation

 Inspection uncovered a subtle contamination path in [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L1034-L1039): adding `generation_architecture`, `kg_mode`, `kg_contributed_to_fusion`, `kg_candidate_count`, and `kg_path_count` to `ctx.context_provenance` causes `DetectionPromptBuilder` (`_sanitize_context_json`) to serialize run-mode labels directly into `<UNTRUSTED_SECURITY_DATA>`!

**Mandatory Paired Isolation Invariants for `WP02A.2`:**
1. **Prompt-Pure Provenance:** Strip run-arm/telemetry flags (`generation_architecture`, `kg_mode`, `kg_contributed_to_fusion`, `kg_candidate_count`, `kg_path_count`) from `DetectionGenerationContext.context_provenance` before prompt serialization (or pop them inside `_sanitize_context_json` alongside `assembled_at`). Those telemetry values belong strictly in `GenerationStepRecord.step_metadata` / `ResearchIntegrationTrace`, **never** inside LLM prompt JSON.
2. **Zero Content Delta Fallback Invariant:** Whenever a ticket has zero KG discoveries that pass fusion/context selection (`SELECTED KG = 0` and `INCLUDED graph_context = []`), the parsed `<UNTRUSTED_SECURITY_DATA>` JSON of `KG_ASSISTED` and `FLAT_RETRIEVAL_NO_KG` MUST be **100% byte-identical** (given identical flat retrieval & bundle inputs).
3. **Singleton Cross-Run Isolation:** Because `ResearchRuntimeFactory` shares singleton `retriever`, `graph_service` (`RuntimeKnowledgeGraph`), and `grounding_adapter` across calls:
   - Ensure `expand()`, `fuse()`, `apply_grounding()`, and `assemble()` never mutate shared `RuntimeKnowledgeGraph` nodes/edges or cached retrieval records in place (copy lists/dicts per call).
   - When `FLAT_RETRIEVAL_NO_KG` runs (even immediately after a `KG_ASSISTED` run on the same process), assert `expanded_result is None`, `bundle.graph_context == []`, `sum(item.candidate_origin != CandidateOrigin.FLAT) == 0`, `context.graph_context == []`, and `kg_triples_serialized_count == 0`.
