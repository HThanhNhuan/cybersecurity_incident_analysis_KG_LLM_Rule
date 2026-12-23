# AW09-WP02A.2-B0 — Authorized Change Proposal (`WP02A.2` Scope Only)

**Document ID:** `AW09_WP02A2_B0_AUTHORIZED_CHANGE_PROPOSAL.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B0`  
**Execution Mode:** DESIGN ONLY (Awaiting reviewer approval before modifying any code)

---

## 1. Scope & Strict Boundaries

This change proposal refines `WP02A.0` draft items `CHG-05` and `CHG-06` into six surgical, zero-migration implementation units (`WP02A2-01` through `WP02A2-06`) strictly scoped to `WP02A.2`:
- **Permitted when `WP02A.2` is authorized:** Stage 5–9 KG fusion scoring, bounded `graph_context` propagation into prompt context, 6-stage origin-separated lineage persistence, structured `<UNTRUSTED_SECURITY_DATA>` prompt verification, claim-level verification attribution, paired `FLAT` vs `KG` purity/isolation, and additive DTO/`ResearchIntegrationTrace` readback.
- **Explicitly Deferred / Prohibited in `WP02A.2`:**
  - Zero external LLM API calls (no live Gemini/OpenAI HTTP requests).
  - Zero database schema migrations (all new telemetry uses JSON `step_metadata` / `summary_json`).
  - Zero synthetic backfills on historical DB runs (`data/app.db`).
  - No `WP02A.3` changes (`backend/tickets/observable_extractor.py`, `backend/application/integration/grounding_contract_adapter.py`, `log_source.service` rule expansion, or live repair loop enablement).
  - No modifications to frozen datasets or historical archives.

---

## 2. Proposed Implementation Units (`WP02A2-01` .. `WP02A2-06`)

### `WP02A2-01` — Stage 5 BFS Hop & Path Confidence Metadata
- **Target File:** [`backend/graph/expansion/graph_expansion_service.py`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/graph_expansion_service.py#L37-L339) (`ExpansionResult.expansion_stats`, `expand()`).
- **Proposed Change:** Keep existing traversal behavior, `TraversalPolicy`, `GraphScope.EVALUATION_ONLY` quarantine, and return fields unchanged. Populate additive `node_hop_map`, `node_path_confidence_map`, and `traversed_edge_hops` inside `ExpansionResult.expansion_stats` directly from the BFS queue (`curr_hop` and bottleneck edge `confidence`).
- **Contract:** Backward-compatible; callers inspecting only `discovered_evidence_ids` / `traversed_edges` / `path_explanations` experience zero breaking changes.

### `WP02A2-02` — Stage 6 Graph Score Propagation, Bounded `graph_context`, & Exclusion Telemetry
- **Target Files:** [`backend/fusion/fusion_config.py`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py#L46-L83), [`backend/fusion/evidence_fusion_service.py`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py#L290-L630).
- **Proposed Change:**
  1. Preserve documented fusion weights (`w_retrieval=0.40, w_graph=0.25, w_source=0.20, w_ticket=0.15`).
  2. Fix `fuse()` Section 3c to compute deterministic `graph_relevance_score = round(path_conf / max(1, hop), 4)` using Stage 5 BFS `hop` & `KGEdge.confidence` for **both** `CandidateOrigin.GRAPH_DISCOVERED` and `CandidateOrigin.DUAL`.
  3. Default selection via unified `final_fusion_score` without unprincipled blind quota forcing (optional configurable `enable_kg_slot_reservation: bool = False`, guarded by `min_kg_fusion_score` and `top_k_flat_anchors` non-displacement if enabled for sensitivity experiments).
  4. Replace hardcoded `hop=1` on `METHOD_D_TRAVERSAL` `GraphContextItem` entries with real Stage 5 hop depths, sort `GraphContextItem` deterministically (`METHOD_D_TRAVERSAL` connected to `selected_evidence_ids` prioritized, then shortest `hop`, `-confidence`), and enforce `max_graph_context_edges = 25` uniformly across `traversed_edges` + `LOCAL_SUPPORTING_CONTEXT`.
  5. Persist `bundle.fusion_metadata["lineage"]`: `pooled_by_origin`, `selected_by_origin`, and `excluded_candidates` (`evidence_id`, `origin`, `final_fusion_score`, `reason_code`).

### `WP02A2-03` — Stage 7 Bounded `graph_context`, Pruning Attribution, & Prompt Purity
- **Target Files:** [`backend/detection_spec/context_models.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_models.py#L7-L107), [`backend/detection_spec/context_assembler.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py#L175-L429), [`backend/detection_spec/prompt_builder.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py#L20-L183).
- **Proposed Change:**
  1. Add `ContextGraphPathItem` (`source_node_id`, `relation_type`, `target_node_id`, `hop`, `confidence_tier`, `context_origin`; forbidding `EVALUATION_ONLY` scope) and `graph_context: List[ContextGraphPathItem] = Field(default_factory=list)` on `DetectionGenerationContext`.
  2. Add `max_graph_context_items: int = 12` and `max_graph_context_chars: int = 4000` to `DetectionContextBudget`, plus optional compact `graph_hops` / `graph_relevance_score` on `ContextEvidenceItem`.
  3. In `DetectionContextAssembler.assemble()`: prioritize `bundle.graph_context` edges connected to retained `evidence_items`, `grounded_attacks`, or `grounded_entities`; enforce char budget inside `_run_pruning_pass()`; record exact `excluded_evidence_items` (`evidence_id`, `candidate_origin`, `reason_code`), `excluded_graph_context_edges`, and active `budget` dict inside `context_truncation_diagnostics` & `context_provenance`.
  4. In `DetectionPromptBuilder` (`_sanitize_context_json`): strip operational run-arm keys (`generation_architecture`, `kg_mode`, `kg_contributed_to_fusion`, `kg_candidate_count`, `kg_path_count`) alongside timestamps so `<UNTRUSTED_SECURITY_DATA>` never leaks execution-arm flags. Add brief `SYSTEM_PROMPT_TEMPLATE` note clarifying `graph_context` shows corroborating relational triples while all `selection_conditions[].evidence_ids` must still cite valid IDs from `evidence_items[]`.

### `WP02A2-04` — Structured Prompt Verification Utility & Claim Attribution
- **Target Files:** New shared verifier module `backend/detection_spec/prompt_exposure_verifier.py` (or helper in `backend/detection_spec/`), [`backend/detection_spec/detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py#L562-L1516).
- **Proposed Change:**
  1. Implement deterministic `verify_serialized_prompt_exposure(system_prompt, user_prompt)` (strict `<UNTRUSTED_SECURITY_DATA>` JSON parsing, origin-stratified `evidence_items` + body verification, `graph_context` triple verification, `estimated_tokens_char_div_4`, and `EVALUATION_ONLY` guard) plus `compare_paired_prompt_payloads(flat_prompt, kg_prompt)`.
  2. Extend `DetectionSpecValidator` / `GenerationWorkflowService` Stage 9 to emit origin-aware `claim_attributions` across `selection_conditions`, `filters`, `attack_techniques`, and `log_source`, computing `origin_verification_summary` (`verified_kg_only_evidence_ids`, `accepted_claims_citing_kg_only`, `rejected_claims_citing_kg_only`, etc.).

### `WP02A2-05` — Stage 4–9 Workflow Wiring & Non-Contaminating Persistence
- **Target File:** [`backend/application/services/generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L660-L1892).
- **Proposed Change:**
  1. Stop mutating `ctx.context_provenance` with `generation_architecture` / `kg_*` flags before prompt generation (`lines 1034-1039`).
  2. Fix `lines 1093-1094` to read `ctx.context_truncation_diagnostics` and `active_budget.model_dump()`.
  3. Remove hardcoded `"kg_triples_injected_count": 0` (`lines 1081-1082`); compute real `INCLUDED` KG item/triple counts in Stage 7 and overwrite/verify actual `SERIALIZED` counts in Stage 8 using `verify_serialized_prompt_exposure(...)` (for primary and repair prompts if run).
  4. Record distinct `FLAT_ONLY` / `KG_ONLY` / `DUAL_ORIGIN` IDs, excluded-item reasons, `CITED` breakdowns, and Stage 9 `claim_attributions` / `origin_verification_summary` inside `GenerationStepRecord.step_metadata` and `EvidenceSnapshotRecord.summary_json`.

### `WP02A2-06` — Additive `ResearchIntegrationTrace` & API DTO Exposure
- **Target Files:** [`backend/application/research_trace/trace_models.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py#L124-L320), [`backend/application/research_trace/trace_builder.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py#L216-L532), [`backend/application/dto/generation_dto.py`](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py#L72-L260), [`backend/api/schemas/generation.py`](file:///c:/CT502H/thesis-cti/backend/api/schemas/generation.py#L52-L161).
- **Proposed Change:** Surface additive, nullable/default-safe 6-stage `evidence_lineage` summaries (returning `"NOT_RECORDED"` / `None` on historical DB rows without backfilling or coercing missing values to `0`), preserving backward compatibility for all existing UI and API consumers.
