# AW09-WP02A.0 — KG Evidence & Prompt Exposure Contract Design (`WP02A.2`)

**Document ID:** `AW09_WP02A0_KG_CONTEXT_CONTRACT_DESIGN.md`  
**Scope:** Minimal scientifically defensible fix (`WP02A.2` — planning only)  
**Date (UTC):** `2026-12-02`

---

## 1. Root Cause Recap & Design Principles

WP01 & `R01` proved that **`0 / 33`** metadata-complete `KG_ASSISTED` DB runs included any KG-discovered evidence item or KG relational triple in `FUSION_COMPLETED` or `CONTEXT_BUILT`, due to three defects:
1. `EvidenceFusionService` (`backend/fusion/evidence_fusion_service.py:336-337`) assigns `(retrieval_score=0.0, graph_relevance_score=0.0)` to `discovered_evidence_ids`, losing `w_retrieval (0.40) + w_graph (0.25) = 0.65`.
2. `DetectionGenerationContext` (`backend/detection_spec/context_models.py:92-107`) has **no `graph_context` field**, dropping `EvidenceBundle.graph_context`.
3. `GenerationWorkflowService` (`lines 1069-1071`) hardcodes `"kg_triples_injected_count": 0`.

**Non-Negotiable Constraints:**
- Preserve all flat retrieval items and documented [`EvidenceFusionConfig`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py#L46-L78) weights (`w_retrieval=0.40, w_graph=0.25, w_source=0.20, w_ticket=0.15`) — **no arbitrary weights**.
- Do not modify frozen retrieval experiments (`outputs/retrieval_v1_1`, `outputs/kg_eval_1_1`, `outputs/kg_strong_eval`).
- Maintain strict `FLAT_RETRIEVAL_NO_KG` vs `KG_ASSISTED` treatment contrast (shared model, ticket, prompt instructions, flat retrieval list, budget policy, and validator).

---

## 2. Formal Evidence Lineage State Machine (`6` Distinct States)

Every candidate `evidence_id` and graph path must track state explicitly without conflating missing data with zero:

| State | Authoritative Source | Missing-Data / Unreached Semantics |
|---|---|---|
| 1. `DISCOVERED` | `KG_COMPLETED.step_metadata` (`discovered_evidence_ids`, `traversed_edges`) & `RETRIEVAL_COMPLETED` (`top_evidence_ids`) | Stage skipped (`FLAT_RETRIEVAL_NO_KG`) -> `NOT_APPLICABLE_FLAT_ARM`; Stage failed -> `STAGE_NOT_REACHED`. |
| 2. `SELECTED` | `FUSION_COMPLETED.step_metadata` (`supporting_evidence_ids` + `candidate_origins`) & `EvidenceBundle.graph_context` | Older metadata missing lists -> `MISSING_EXPOSURE_METADATA` (never coerced to `0`). |
| 3. `INCLUDED` | `CONTEXT_BUILT.step_metadata` (`included_evidence_ids`, `context_truncation_diagnostics`) | Tracks post-budget retained IDs + explicit `excluded_reasons` map. |
| 4. `SERIALIZED` | `DRAFT_GENERATED.step_metadata` (`prompt_injected_evidence_ids`, `kg_triples_serialized_count`, `request_fingerprint_sha256`) verified directly against outbound prompt text | `"NOT_AVAILABLE"` when provider not called; exact substring check `eid in user_prompt_text` + edge IDs serialized. |
| 5. `CITED` | Draft `LLMDetectionSpecificationDraft` (`evidence_ids`, constituent component citations) | `[]` when draft failed; broken down by origin (`FLAT`, `GRAPH_DISCOVERED`, `DUAL`). |
| 6. `VERIFIED` | `SPEC_VERIFIED.step_metadata` + `DetectionSpecValidator` `field_decisions` & `SPEC_VERIFIED` outcome | Citations from `GRAPH_DISCOVERED` vs `FLAT` only promote to `VERIFIED` if `validator_status == "VERIFIED"`. |

---

## 3. Minimal Architectural Changes (`4` Exact Modules)

### 3.1 `backend/fusion/evidence_fusion_service.py` (Propagate Documented Graph Score & Reserve Bounded KG Exposure)
- **Existing Behavior (`lines 311-346`):** Extracts `expanded_result.discovered_evidence_ids` with `retrieval_score=0.0, graph_relevance_score=0.0`, guaranteeing rank failure vs flat items.
- **Proposed Behavior:**
  1. Derive each discovered node's shortest hop depth (`hop` from `traversed_edges` / BFS queue) and governing edge confidence (`DETERMINISTIC` = `1.0`, `STRONG` = `0.7` per existing `ConfidenceTier` semantics, or edge `.confidence`), setting deterministic `graph_relevance_score = round(edge_conf / max(1, hop), 4)` (bound `[0.0, 1.0]`). Populate `graph_hops`, `graph_path`, and `graph_relations`.
  2. Enforce documented **channel reservation within budget (`max_supporting_evidence = 10`)** ONLY when `expanded_result` yields non-empty runtime-safe `GRAPH_DISCOVERED` candidates: retain top `flat_slots = min(len(flat), max(6, max_supporting_evidence - max_kg_discovered_slots))` flat items AND allow up to `max_kg_discovered_slots = 3` highest-scoring distinct `GRAPH_DISCOVERED` evidence items (`GRAPH_SCOPE != EVALUATION_ONLY`, ordered deterministically by `(-final_fusion_score, evidence_id)`), filling any unused slots back with flat candidates so flat evidence is never starved and total `supporting_evidence` stays `<= 10`.
  3. Record exact fusion-level attribution counters & `excluded_candidates_reasons` (`"BUDGET_CAP"`, `"DUPLICATE_CORRELATION"`, `"ZERO_GRAPH_DISCOVERIES"`).
  4. In `FLAT_RETRIEVAL_NO_KG` (`expanded_result is None`), guarantee `graph_context == []` and zero `GRAPH_DISCOVERED` items (no shared cache bleed!).

### 3.2 `backend/detection_spec/context_models.py` & `backend/detection_spec/context_assembler.py`
- **Existing Behavior:** `DetectionGenerationContext` omits `bundle.graph_context`; `CONTEXT_BUILT` reports `bounded_token_estimate = "NOT_AVAILABLE"`.
- **Proposed Behavior:**
  1. Add `ContextGraphPathItem` (`source_node_id`, `relation_type`, `target_node_id`, `hop`, `confidence_tier`) and field `graph_context: List[ContextGraphPathItem] = Field(default_factory=list)` on `DetectionGenerationContext` (plus budget cap `max_graph_context_items: int = 12` and `max_graph_context_chars: int = 4000` inside `DetectionContextBudget`).
  2. When `bundle.graph_context` is non-empty (`KG_ASSISTED`), sort deterministically by `(item.hop, -item.confidence, item.source_node_id, item.relation_type, item.target_node_id)`, filter strictly `graph_scope != "EVALUATION_ONLY"`, prioritize edges incident to `bounded_evidence_items` or grounded `attack_techniques` (never forcing irrelevant disconnected edges!), and enforce char budget (`max_context_chars = 32000`), logging any pruned graph edges in `context_truncation_diagnostics["graph_context_truncated_count"]` & `exclusion_reasons`.
  3. Add deterministic character/token estimate (`ceil(len(serialized_prompt_chars) / 4)`) labeled `estimated_tokens_char_div_4` so `bounded_token_estimate` is a reproducible integer metric alongside byte/char length.
  4. In `FLAT_RETRIEVAL_NO_KG`, assert `context.graph_context == []` and `len(context.evidence_items` with `candidate_origin == 'GRAPH_DISCOVERED') == 0`.

### 3.3 `backend/detection_spec/prompt_builder.py`
- Wrap `DetectionGenerationContext.model_dump()` (which now includes `graph_context` when populated) inside `<UNTRUSTED_SECURITY_DATA>` and explicitly document in `SYSTEM_PROMPT_TEMPLATE`: `graph_context` provides relational ATT&CK/tool/malware corroboration connecting retrieved evidence, while all `selection_conditions` must cite valid `evidence_id`s from `evidence_items` (never inventing node IDs as fake `evidence_id`s).

### 3.4 `backend/application/services/generation_workflow_service.py` (`1069-1071`, `1245-1356`)
- Remove hardcoded `"kg_triples_injected_count": 0`; compute real `kg_triples_count = len(ctx.graph_context)` and verify how many appear in `user_prompt_text` (`kg_triples_serialized_count`).
- Record `kg_discovered_included_ids` (subset of `included_evidence_ids` whose `candidate_origin in {"GRAPH_DISCOVERED", "DUAL"}`), `kg_discovered_serialized_ids`, and `exposure_status`: `"POSITIVE_GRAPH_EXPOSURE"` | `"ZERO_GRAPH_DISCOVERIES"` | `"SKIPPED_FLAT_ARM"`.

---

## 4. Paired Treatment Contrast & Required Negative Controls

| Negative Control Test Case | Required Assertion |
|---|---|
| **NC-1: Traversal Without Fusion Selection** | Mock `EvidenceFusionService` yielding empty `supporting_evidence` from `GRAPH_DISCOVERED` & empty `graph_context` -> assert `exposure_status` reflects `SELECTED=0, INCLUDED=0, SERIALIZED=0` even when `KG_COMPLETED.discovered_evidence_ids` > 0. |
| **NC-2: Empty / Disconnected Graph** | Empty runtime graph or isolated seed node -> assert `graph_context == []`, zero fabricated edges/triples, clean fallback to flat evidence only. |
| **NC-3: Strict `FLAT_RETRIEVAL_NO_KG` Isolation** | Run identical ticket under `FLAT_RETRIEVAL_NO_KG` immediately after `KG_ASSISTED` -> assert `FLAT` has `0` `GRAPH_DISCOVERED` items, `graph_context == []`, and `kg_triples_serialized_count == 0` (zero shared-cache bleed). |
| **NC-4: Budget Truncation Reflects Accurately** | Tight `DetectionContextBudget(max_evidence_items=2, max_graph_context_items=2, max_context_chars=3500)` -> assert truncated KG items/edges are **excluded** from `prompt_injected_evidence_ids` & `kg_triples_serialized_count`, and recorded accurately in `context_truncation_diagnostics`. |
