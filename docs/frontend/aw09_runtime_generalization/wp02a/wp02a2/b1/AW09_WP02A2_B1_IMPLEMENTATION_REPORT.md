# AW09-WP02A.2-B1 — Implementation Report

**Document ID:** `AW09_WP02A2_B1_IMPLEMENTATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Status:** `AW09_WP02A2_B1_READY_FOR_REVIEW`

---

## 1. Executive Summary

`AW09-WP02A.2-B1` implements all ten mandatory reviewer design corrections (`B0-F01` through `B0-F10`) over an exact 18-file allowlist (`15` production files + `3` new offline test files), delivering genuine KG-to-Stage-6/7/8 evidence and triple propagation, runtime benchmark/scenario quarantine enforcement, structured `<UNTRUSTED_SECURITY_DATA>` prompt-exposure verification, 6-stage separated evidence/triple lineage, strict `B0-F01` claim attribution, paired-arm prompt purity, and backward-compatible trace/DTO/API readback.

Key implementation invariants verified offline:
- **Zero database schema migrations:** Additive metadata is stored in existing `GenerationStepRecord.step_metadata` and `EvidenceSnapshotRecord.summary_json`.
- **Zero synthetic legacy backfill:** Historical/uninstrumented DB rows continue to surface `evidence_lineage_status = "NOT_RECORDED"` and `evidence_lineage = null` across DTO, API response, and `ResearchIntegrationTrace`.
- **Validator & schema preservation:** `DetectionSpecValidator` rules `C1`–`C10` and `DetectionSpecification` / `LLMDetectionSpecificationDraft` Pydantic schemas remain behaviorally intact.
- **No heuristic weight tuning or slot reservation:** Locked weights (`0.40 / 0.25 / 0.20 / 0.15`), `max_supporting_evidence = 10`, and combined `max_graph_context_edges = 25` remain unchanged.

---

## 2. Architecture Changes by Stage

### Stage 5 — Runtime KG Expansion & Scenario Quarantine
- [`traversal_policy.py`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/traversal_policy.py): Added `quarantine_benchmark_scenarios_without_origin: bool = True` (defaulting to strict quarantine when `origin_scenario_id is None`).
- [`graph_expansion_service.py`](file:///c:/CT502H/thesis-cti/backend/graph/expansion/graph_expansion_service.py):
  - Blocks `BENCHMARK_SCENARIO` nodes (including scenario seeds) whenever `origin_scenario_id is None` (under `quarantine_benchmark_scenarios_without_origin=True`) or mismatches `origin_scenario_norm`.
  - Blocks `EVALUATION_ONLY` scope and `benchmark_ground_truth` `EvidenceNode`s across traversal.
  - Propagates exact BFS shortest-hop (`node_hop_map`), highest bottleneck confidence (`min(edge.confidence)` along valid edges), and deterministic path-key ordering (`evidence_path_metadata`, `traversed_edge_hops`) into `ExpansionResult.expansion_stats`.
  - Emits `quarantine_audit` (`origin_scenario_id`, `quarantine_benchmark_scenarios_without_origin`, `scenario_nodes_in_graph`, `eval_edges_in_graph`, `benchmark_gt_evidence_nodes_in_graph`, `physically_isolated_runtime_graph`).

### Stage 6 — Evidence Fusion, Bottleneck Path Scoring & Bounded Graph Context
- [`fusion_config.py`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_config.py): Retains locked weights (`0.40` semantic, `0.25` graph relevance, `0.20` source reliability, `0.15` observable match), `max_supporting_evidence = 10`, `max_graph_context_edges = 25`, and adds explicit `exact_match_anchor_protection: bool = True` with zero KG slot reservation.
- [`evidence_fusion_service.py`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py):
  - Computes `graph_relevance_score = round(path_confidence / max(1, hop), 4)` strictly from structured Stage 5 `expansion_stats["evidence_path_metadata"]` or `traversed_edges` BFS chains for both `GRAPH_DISCOVERED` and `DUAL` (never inferring hops from string arrow formatting; returns `0.0` when structured path metadata is absent).
  - Enforces benchmark/scenario quarantine on fusion inputs and rejects disconnected/incomplete graph edges (`DISCONNECTED_OR_INCOMPLETE_PATH`, `INCOMPLETE_MISSING_NODE_PROVENANCE`, `MAX_GRAPH_CONTEXT_EDGES_CAP`).
  - Explicitly protects eligible `exact_match` flat anchors with complete per-candidate displacement and cutoff logging (`EXACT_MATCH_ANCHOR_OVER_BUDGET`, `DISPLACED_BY_PROTECTED_EXACT_MATCH_ANCHOR`, `BELOW_FUSION_BUDGET_CUTOFF`), while allowing `KG_DISCOVERED` and `DUAL` candidates to compete fairly on unified `final_score` for remaining slots.

### Stage 7 — Prompt-Facing Projection & Bounded `graph_context`
- [`context_models.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_models.py): Adds `ContextGraphPathItem`, extends `DetectionContextBudget` (`max_graph_context_items = 12`, `max_graph_context_chars = 4000`, `max_context_chars = 32000`), adds optional internal `graph_hops` and `graph_relevance_score` on `ContextEvidenceItem`, and stores runtime attachments via `PrivateAttr` so legacy `DetectionGenerationContext.model_dump()` shape/key contracts remain backward compatible.
- [`context_assembler.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py):
  - Assembles prioritized, connected `graph_context` triples (`<= 12` items, `<= 4000` chars) and prunes orphaned triples whose source/target evidence was dropped during evidence budgeting (`DISCONNECTED_GRAPH_EDGE`).
  - Introduces `build_prompt_projection(context)` and `sanitize_prompt_projection_json(context)` (`ensure_ascii=False`), removing all operational arm names, lineage counts, exclusion reasons, run IDs, timestamps, and ranking-only scores from prompt payloads while keeping `max_context_chars` enforced against `max(len(context.model_dump_json()), len(prompt_projection_json))`.
- [`prompt_builder.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py): Delegates prompt context serialization to `DetectionContextAssembler.sanitize_prompt_projection_json(context)` and documents `graph_context` usage rules in `SYSTEM_PROMPT_TEMPLATE`.

### Stage 8 — Structured Prompt Verification & Invocation Isolation
- [`prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_exposure_verifier.py) *(new)*:
  - Strict `<UNTRUSTED_SECURITY_DATA>` extractor rejecting missing/multiple blocks, duplicate JSON keys (`object_pairs_hook`), conflicting duplicate `evidence_id` entries, and invalid schemas.
  - Exact body and triple verifier comparing prompt JSON against trusted `DetectionGenerationContext` records without `len >= 4` heuristics (supporting short observables like `ps` or `-c`), auditing forbidden operational keys, and reporting Unicode chars, UTF-8 bytes, and `estimated_tokens_char_div_4` separately.
  - Implements `verify_provider_outbound_envelope(...)` (offline Gemini `system_instruction`/`contents` & OpenAI `instructions`/`input`/`model`) and `compare_paired_prompt_payloads(...)`.
- [`detection_spec_service.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py): Attaches `serialized_prompt_evidence` onto failed provider exceptions (`B0-F02`) and assigns a distinct explicit `repair_invocation_id` when optional repair executes.

### Stage 9 — Evidence-Level Claim Attribution (`B0-F01`, `B0-F09`)
- [`detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py): Preserves existing `C1`–`C10` validation logic and adds internal `per_evidence_support` map inside `evaluate_condition_evidence_grounding`, plus `DetectionSpecValidator.build_evidence_claim_attribution(...)`:
  - Promotes an evidence ID to `VERIFIED` contribution **only** when `spec.validation_status == VERIFIED`, relevant claim `decision == ACCEPTED`, evidence was serialized/traceable in the cited invocation, validator proof is `SUPPORTS_CLAIM` (never `NOT_VERIFIABLE` or `NOT_SUPPORTING`), and grounding requirements hold.
  - Separates `unpromoted_evidence_statuses`, `unknown_or_invalid_citations`, and sets `graph_triple_verification_status = "NOT_APPLICABLE"` because `DetectionSpecification` cites `evidence_id`s rather than graph triples.

### Workflow Orchestration & Readback API/DTO/Trace
- [`generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py): Orchestrates full Stage 4–9 lineage recording (`DISCOVERED -> SELECTED -> INCLUDED -> SERIALIZED -> CITED -> VERIFIED`), preserves assigned arm independently of `0` KG contribution, forwards `expansion_stats` to fusion, verifies Stage 8 exposure on serialized prompts (including on provider exceptions & malformed draft JSON `DRAFT_PARSE_REJECTED`), enforces Stage 5 quarantine eligibility metadata, and persists additive lineage snapshots without modifying DB schemas.
- [`trace_models.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_models.py), [`trace_builder.py`](file:///c:/CT502H/thesis-cti/backend/application/research_trace/trace_builder.py), [`generation_dto.py`](file:///c:/CT502H/thesis-cti/backend/application/dto/generation_dto.py), and [`generation.py`](file:///c:/CT502H/thesis-cti/backend/api/schemas/generation.py): Expose additive `evidence_lineage_status`, `evidence_lineage`, `graph_triple_lineage`, `prospective_quarantine_status`, `prospective_evaluation_eligible`, `claim_attribution_result`, and `prompt_exposure_verification` fields, cleanly returning `"NOT_RECORDED"` / `null` for historical DB rows.
