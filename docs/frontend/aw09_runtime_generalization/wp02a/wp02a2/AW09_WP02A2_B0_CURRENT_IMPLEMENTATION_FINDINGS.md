# AW09-WP02A.2-B0 — Current Implementation Findings (Stage 4–9 & Trace Exposure)

**Document ID:** `AW09_WP02A2_B0_CURRENT_IMPLEMENTATION_FINDINGS.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B0` (Investigation & Design Gate)  
**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Execution Mode:** STRICT INVESTIGATION & DESIGN ONLY (Zero production/test edits; Zero external LLM calls)

---

## 1. Executive Summary

Direct code inspection of Stages 4–9 and downstream persistence confirms **eight concrete architectural defects** preventing Knowledge Graph (KG) evidence and relational paths from contributing causally, observably, or verifiably to LLM detection generation:

1. **Both `GRAPH_DISCOVERED` and `DUAL` candidates receive `graph_relevance_score = 0.0`** in [`EvidenceFusionService.fuse()`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py#L311-L346) whenever Stage 5 runs [`GraphExpansionService.expand()`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/graph_expansion_service.py#L78-L339) (which emits `ExpansionResult`, not `method_d_candidates`). Pure `GRAPH_DISCOVERED` items lose `w_retrieval (0.40) + w_graph (0.25) = 0.65` of the fusion budget; `DUAL` items lose `w_graph = 0.25`.
2. **Stage 6 truncation (`max_supporting_evidence = 10`) drops pooled items without exclusion telemetry** and predates Stage 7's `max_evidence_items = 20` limit ([`fusion_config.py`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py#L58), [`context_models.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_models.py#L85)).
3. **`GraphContextItem` hardcodes `hop = 1` on all traversed edges and omits a cap on `traversed_edges`** ([`evidence_fusion_service.py`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py#L482-L545)).
4. **`DetectionGenerationContext` has no `graph_context` field and drops per-item graph path metadata** (`graph_hops`, `graph_path`, `graph_relevance_score`), silently discarding `bundle.graph_context` before prompt assembly ([`context_models.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_models.py#L92-L107), [`context_assembler.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py#L217-L242)).
5. **Stage 7 (`CONTEXT_BUILT`) has three separate bugs in [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L1033-L1097)**:
   - Hardcodes `"kg_triples_injected_count": 0` and `"kg_prompt_injection_status": "KG_TRIPLES_INJECTED = 0"` (L1081–1082).
   - Reads wrong keys `"truncation"` and `"budget"` from `ctx.context_provenance` instead of `"context_truncation_diagnostics"`, leaving Stage 7 truncation diagnostics permanently `{}` (L1093–1094 vs [`context_assembler.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py#L324)).
   - Mutates `ctx.context_provenance` with `generation_architecture`, `kg_mode`, `kg_contributed_to_fusion`, `kg_candidate_count`, and `kg_path_count` **before prompt serialization** (L1034–1039), leaking arm/run diagnostics into `<UNTRUSTED_SECURITY_DATA>` and violating pure `FLAT` vs `KG` prompt isolation.
6. **Stage 8 serialized-prompt verification relies on naive whole-prompt substring checks** (`eid in user_prompt_text`) that do not parse `<UNTRUSTED_SECURITY_DATA>` JSON, do not inspect outbound provider payloads, and do not track serialized KG triples or `FLAT`/`GRAPH_DISCOVERED`/`DUAL` exposure ([`generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L1546-L1564)).
7. **Stage 5 invocation omits scenario quarantine and seed node enrichment**, passing only `seed_evidence_ids=seed_eids` without `seed_node_ids` or `TraversalPolicy(origin_scenario_id=...)` ([`generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L716-L718)), and classifies `generation_architecture = "KG_ASSISTED"` purely on Stage 5 output existence (L819–825) regardless of fusion/prompt contribution.
8. **Stage 9 validation, `ResearchIntegrationTrace`, and `GenerationRunDTO` lack origin-aware claim attribution and 6-stage lineage persistence**, preventing attribution of `VERIFIED` claims back to `FLAT_ONLY` vs `KG_ONLY` vs `DUAL_ORIGIN` evidence ([`detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py#L562-L1516), [`trace_builder.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py#L216-L310)).

---

## 2. Stage-by-Stage Technical Findings

### 2.1 Stage 4 (`RETRIEVAL_COMPLETED`)
- **Modules:** [`RetrievalRuntimeLoader`](file:///c:/CT502H/thesis-cti/backend/application/integration/retrieval_runtime_loader.py#L32-L158), [`HybridRetrievalService.retrieve()`](file:///c:/CT502H/thesis-cti/backend/services/hybrid_retrieval_service.py#L56-L150), [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L575-L614).
- **Behavior:** Loads frozen caches (`outputs/retrieval_v1/evidence_catalog_cache.json`, `dense_cache.npz`, `canonical_entities.json`) via singleton `_cached_retriever`. Stage 4 persists `retrieved_count`, `top_evidence_ids[:10]`, and top-20 `items_trace` entries (`evidence_id`, `source_dataset`, `retrieval_score`, `rank`, `exact_match`, `bm25_score`, `dense_score`, `rrf_score`).
- **Assessment:** Flat retrieval scores and ranks are cleanly structured and deterministic. Cached retriever is read-only over frozen artifacts.

### 2.2 Stage 5 (`KG_COMPLETED`)
- **Modules:** [`RuntimeKnowledgeGraphLoader`](file:///c:/CT502H/thesis-cti/backend/application/integration/runtime_graph_loader.py#L63-L244), [`GraphExpansionService.expand()`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/graph_expansion_service.py#L78-L339), [`TraversalPolicy`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/traversal_policy.py#L21-L88), [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L660-L857).
- **Behavior:** `ResearchRuntimeFactory` injects `GraphExpansionService(graph=RuntimeKnowledgeGraph)` as `self.graph_service`. When `self.graph_service` is non-None:
  - `GenerationWorkflowService` (L716–718) matches signature `seed_evidence_ids` and calls `self.graph_service.expand(seed_evidence_ids=seed_eids)` with **no `seed_node_ids`** and **no `policy`** (default `TraversalPolicy`: `max_hops=2`, `max_expanded_nodes=50`, `max_expanded_edges=100`, `allowed_confidence_tiers={DETERMINISTIC}`, `reverse_evidence_budget=20`, `origin_scenario_id=None`).
  - `ExpansionResult` (L37–46) returns `seed_nodes`, `expanded_nodes`, `traversed_edges: List[KGEdge]`, `discovered_evidence_ids: List[str]`, `path_explanations: List[str]`, `expansion_stats`, `blocked_stats`.
  - Notice `GraphExpansionService.expand()` tracks `curr_hop` internally on its BFS queue (L117, L227, L319), **but discards per-node / per-edge hop distances** in `ExpansionResult` — keeping only strings in `path_explanations`.
  - Note `ExpansionResult` does **not** contain `method_d_candidates` or `ranked_candidates`; repo-wide `git grep` confirms `method_d_candidates` is only produced by offline evaluator scripts (`kg_adaptive_evaluator.py`, `kg_strong_evaluator.py`), never by runtime `GraphExpansionService`.
  - `GenerationWorkflowService` (L819–825) sets `arch_mode = "KG_ASSISTED" if kg_contributed_to_fusion else "FLAT_RETRIEVAL_NO_KG"` based solely on Stage 5 returning any `discovered_evidence_ids`, `path_explanations`, `traversed_edges`, or `method_d_candidates` — **conflating Stage 5 traversal output with actual downstream contribution**.

### 2.3 Stage 6 (`FUSION_COMPLETED`) & `EvidenceSnapshotRecord`
- **Modules:** [`EvidenceFusionService.fuse()`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py#L290-L630), [`EvidenceFusionConfig`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py#L46-L90), [`ScoreNormalizer`](file:///c:/CT502H/thesis-cti/backend/fusion/score_normalizer.py#L63-L80), [`EvidenceBundle`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_models.py#L195-L230), [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L879-L976).
- **Exact Root Causes of Zero KG Selection:**
  1. **Flat Score Dominance vs. Zero Graph Score:** Configured fusion weights ([`fusion_config.py:52-55`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py#L52-L55)) are `w_retrieval = 0.40`, `w_graph = 0.25`, `w_source = 0.20`, `w_ticket = 0.15`.
     - In `EvidenceFusionService.fuse()` Section 3c (`lines 311-346`), `discovered_evidence_ids` WITHOUT `method_d_candidates` are inserted into `pool` with `"retrieval_score": 0.0` AND `"graph_relevance_score": 0.0`!
     - Even when an item is seen in both channels (`deid in pool` -> `CandidateOrigin.DUAL`, `lines 317-323`), `graph_relevance_score` is **still left at `0.0`**!
     - Result: a `FLAT` rank-1 item scores `~0.70` and rank-10 scores `~0.42–0.46`, whereas a pure `GRAPH_DISCOVERED` item receives zero from both `w_retrieval (0.40)` and `w_graph (0.25)` and can earn at most `w_source + w_ticket = 0.35` (typically `~0.17–0.28`), guaranteeing exclusion from top `max_supporting_evidence = 10` (`lines 465-472`).
  2. **Uncapped & Mis-hopped `graph_context`:** In Section 7 (`lines 482-510`), every edge from `traversed_edges` is inserted into `GraphContextItem` with hardcoded `hop=1` (L502) and **no limit check against `max_graph_context_edges = 25`** (L495 only checks `edge_key not in seen_edges`, whereas L530 enforces `max_graph_context_edges` on `LOCAL_SUPPORTING_CONTEXT`).
  3. **Incomplete Stage 6 Telemetry:** `FUSION_COMPLETED.step_metadata` (`generation_workflow_service.py:912-926`) records only `supporting_evidence_ids` (the surviving top-10) and `candidate_count`; it drops:
     - origin splits (`FLAT`, `GRAPH_DISCOVERED`, `DUAL`) across pooled vs selected items,
     - `graph_context` edge counts / origins (`METHOD_D_TRAVERSAL` vs `LOCAL_SUPPORTING_CONTEXT`),
     - per-candidate fusion exclusion reasons for dropped items (`len(pool) > 10`).
     - `EvidenceSnapshotRecord.summary_json` (L938–960) stores `kg_discovered_evidence_ids` and `fusion_supporting_evidence_count` / `top_evidence_ids[:5]`, likewise omitting selected vs excluded origin reconciliation.

### 2.4 Stage 7 (`CONTEXT_BUILT`)
- **Modules:** [`DetectionContextAssembler.assemble()`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py#L175-L429), [`DetectionGenerationContext`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_models.py#L92-L107), [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L1030-L1099).
- **Exact Defects:**
  1. **Silent Discard of `bundle.graph_context`:** `DetectionGenerationContext` (`context_models.py:92-107`) has `evidence_items`, `grounded_attacks`, `grounded_entities`, `detection_context`, etc., but **zero field for `graph_context` / KG triples**. `DetectionContextAssembler.assemble()` never reads `bundle.graph_context`.
  2. **Silent Discard of Evidence Graph Attribution:** `ContextEvidenceItem` (`context_models.py:7-28`) includes `candidate_origin` and `provenance_summary.graph_relations`, but drops `graph_hops`, `graph_path`, `graph_relevance_score`, `retrieval_rank`, and `supporting_technique_ids`.
  3. **Budget Mismatch (`10` vs `20`) & Blind Pruning:** `DetectionContextBudget.max_evidence_items` is `20` (`context_models.py:85`) while `EvidenceFusionConfig.max_supporting_evidence` is `10`. `_run_pruning_pass()` (`context_assembler.py:342-375`) pops `evidence_items` when exceeding `max_context_chars = 32000`, recording only integer counts (`evidence_items_truncated_count`) without recording which `evidence_id`s or `candidate_origin`s were pruned.
  4. **Stage 7 Telemetry Bugs (`generation_workflow_service.py`):**
     - L1081–1082 hardcode `"kg_triples_injected_count": 0` and `"kg_prompt_injection_status": "KG_TRIPLES_INJECTED = 0"`.
     - L1093–1094 inspect `ctx.context_provenance.get("truncation", {})` and `ctx.context_provenance.get("budget", {})` — neither key exists because `DetectionContextAssembler` (`context_assembler.py:324, 409`) stores `"context_truncation_diagnostics"` and never writes `"budget"` into `context_provenance`.
     - L1034–1039 inject `"generation_architecture"`, `"kg_mode"`, `"kg_contributed_to_fusion"`, `"kg_candidate_count"`, and `"kg_path_count"` into `ctx.context_provenance` **before** Stage 8 calls `DetectionPromptBuilder.build_prompt(ctx)` (and `_sanitize_context_json` in [`prompt_builder.py:159-162`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py#L159-L162) only strips `assembled_at` and `bundle_generated_at`), contaminating `<UNTRUSTED_SECURITY_DATA>` with execution-arm metadata.

### 2.5 Stage 8 (`DRAFT_GENERATED`) & Outbound Provider Serialization
- **Modules:** [`DetectionPromptBuilder`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py#L185-L199), [`DetectionSpecificationService`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py#L98-L240), [`GeminiProvider.generate_with_telemetry()`](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py#L335-L504), [`OpenAIResponsesProvider`](file:///c:/CT502H/thesis-cti/backend/detection_spec/openai_provider.py#L490-L515), [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L1540-L1662).
- **Prompt & Transport Findings:**
  - `DetectionPromptBuilder.build_prompt(context)` serializes sanitized `context.model_dump()` (minus timestamps) deterministically via `json.dumps(..., indent=2, sort_keys=True)` inside `<UNTRUSTED_SECURITY_DATA>...</UNTRUSTED_SECURITY_DATA>`.
  - Neither `GeminiProvider` (`payload["contents"][0]["parts"][0]["text"] = user_prompt`) nor `OpenAIResponsesProvider` (`request_kwargs["input"] = user_prompt`) truncates or alters `system_prompt` / `user_prompt`; pre-dispatch `compute_request_fingerprint(...)` hashes effective model, purpose, prompts, response schema, temperature, and max tokens.
  - **Verification Gap:** `GenerationWorkflowService` (L1546–1564) determines `prompt_injected_evidence_ids` via naive string search (`eid in user_prompt_text`) and `prompt_evidence_body_included_ids` via 4-char substring search across all of `user_prompt_text`, instead of parsing the `<UNTRUSTED_SECURITY_DATA>` JSON structure, verifying serialized `graph_context` triples, or separating initial draft vs repair context. Nor does Stage 8 record origin-stratified serialized/cited counts (`FLAT`, `GRAPH_DISCOVERED`, `DUAL`).

### 2.6 Stage 9 (`SPEC_VERIFIED`), `ResearchIntegrationTrace`, and `API DTOs`
- **Modules:** [`DetectionSpecValidator.validate_detailed()`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py#L562-L1516), [`evaluate_condition_evidence_grounding()`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py#L325-L525), [`TraceBuilder`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py#L216-L470), [`trace_models.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py#L124-L242), [`GenerationRunDTO`](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py#L72-L260).
- **Verification & Attribution Findings:**
  - `validate_detailed()` ALREADY computes per-condition `field_decisions` (`ACCEPTED` / `REJECTED`) for `selection_conditions[]` and `filters[]` alongside `C1`–`C10` `criterion_traces`, and `evaluate_condition_evidence_grounding()` ALREADY records `candidate_origin` inside each `source_records` entry (`detection_spec_validator.py:422`).
  - **However**, Stage 9 does NOT compute structured **claim-level verification attribution by origin** across all claim components (`selection_conditions`, `filters`, `attack_techniques`, `log_source`) or link whether cited `KG_ONLY` evidence items actually appeared in `INCLUDED` / `SERIALIZED` stages vs causing `ACCEPTED` vs `REJECTED` decisions. Blanket spec-level `validation_status == "VERIFIED"` can pass while all cited `KG_ONLY` items were cosmetic or zero `KG_ONLY` claims passed `C10`.
  - **`ResearchIntegrationTrace` & `GenerationRunDTO` Gaps:** `ContextTrace`, `FusionTrace`, `KnowledgeGraphTrace`, `LLMDraftTrace`, `ValidationTrace`, and `EvidenceSnapshotDTO` lack first-class 6-stage lineage summary fields and must continue distinguishing missing metadata on historical DB rows (`"NOT_RECORDED"` / `None`) from confirmed runtime `0` ([`trace_builder.py:274-282`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py#L274-L282)).

---

## 3. Reconciliation with `WP02A.0` Historical Exposure Denominators

Per [`AW09_WP02A0_AUDIT_EVIDENCE_ADDENDUM.md`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/design/AW09_WP02A0_AUDIT_EVIDENCE_ADDENDUM.md#L12-L36) and its `WP02A.1` classification correction, the `46` `KG_ASSISTED` runs in `data/app.db` remain strictly reconciled without rewriting historical DB state:
- **`7 / 46`** (`15.2%`): reached `CONTEXT_BUILT` and failed (`CONTEXT_BUILD_NOT_SUCCESSFUL`, `APPLICATION_INTEGRATION_BLOCKER`).
- **`6 / 46`** (`13.0%`): `CONTEXT_BUILT = SUCCESS` with `MISSING_EXPOSURE_METADATA` (historical schema predating array fields; strictly NOT coerced to `0`).
- **`33 / 46`** (`71.7%` overall; **`33 / 33 = 100.0%`** of complete-metadata runs): `ZERO_CONTEXT_EXPOSURE_WITHOUT_SERIALIZED_EXTERNAL_PROMPT` (`0` overlap between `KG_COMPLETED` discoveries and `FUSION_COMPLETED` / `CONTEXT_BUILT`; `0` external LLM API calls).
- **`0 / 46`**: `POSITIVE_RECORDED_EXPOSURE`.
