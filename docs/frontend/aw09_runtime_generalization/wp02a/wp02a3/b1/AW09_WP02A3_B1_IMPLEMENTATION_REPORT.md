# AW09-WP02A.3-B1 — Implementation Report

**Document ID:** `AW09_WP02A3_B1_IMPLEMENTATION_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.3-B1`  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**Gate Status:** `AW09_WP02A3_B1_READY_FOR_REVIEW`

---

## 1. Executive Summary

AW09-WP02A.3-B1 completed all five authorized implementation workstreams (`W1`–`W5`) and all eight targeted reviewer corrections (`B1-F01`–`B1-F08`) strictly offline with **zero external LLM calls**, **zero GroqCloud/fallback activation**, and **752/752** protected baseline files unchanged (`data/app.db` SHA-256 `a2d15ee03f3a1ead7a6b876c90f1ebf6085893cd2ad5c7f250ea871ba994d3f5`). All 14 production source changes remain strictly inside the approved B0 allowlist (`wp02a3_b0_proposed_b1_allowlist.json`).

---

## 2. Workstreams Implemented

1. **Workstream 1 — Invocation Attribution & Repair Provenance (`B0-T00`):**
   - Removed the `expected_invocation_id is None` bypass in [`DetectionSpecValidator.build_evidence_claim_attribution`](file:///C:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) and [`GenerationWorkflowService`](file:///C:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py); non-blank independently established invocation IDs are strictly required.
   - Pre-generated `expected_repair_inv_id = new_invocation_id()` before dispatch and passed `repair_invocation_id` into [`DetectionSpecificationService.generate_specification`](file:///C:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py).
   - Added `enable_single_turn_llm_repair: bool = False` (disabled by default); when explicitly enabled, at most one repair attempt is allowed and only for `NEEDS_REVISION` (never `REJECTED`). Failed/rejected repairs preserve primary draft and primary telemetry.
2. **Workstream 2 — Runtime-Safe Retrieval & KG Projection:**
   - [`RetrievalRuntimeLoader`](file:///C:/CT502H/thesis-cti/backend/application/integration/retrieval_runtime_loader.py) excludes all `218` `benchmark_ground_truth` records (`11,539 -> 11,321`) before ExactMatch/BM25/Dense index construction, sanitizes `39` mixed-origin canonical entities, and aligns `dense_cache.npz` (`11,321 x 384`, `use_cache=False`, no disk writes).
   - [`HybridRetrievalService`](file:///C:/CT502H/thesis-cti/backend/services/hybrid_retrieval_service.py) enforces fail-closed defense-in-depth filtering before RRF fusion and `top_k`.
   - [`RuntimeGraphLoader`](file:///C:/CT502H/thesis-cti/backend/application/integration/runtime_graph_loader.py) projects out `218` `benchmark_ground_truth` `EvidenceNode`s in both `outputs/kg_v1_runtime` (`15,418 -> 15,200`) and `outputs/kg_strong_eval/runtime_strong` (`15,453 -> 15,235`), preserving `6,640` runtime-safe edges and accurately distinguishing `raw_artifact_physically_isolated=False` from `in_memory_projected_clean=True` (`RUNTIME_PROJECTED_ISOLATED_GRAPH`).
3. **Workstream 3 — Multi-Category Grounding & Observable Extraction (`B1-F01`, `B1-F05`):**
   - [`NormalizationService`](file:///C:/CT502H/thesis-cti/backend/services/normalization_service.py), [`ObservableExtractor`](file:///C:/CT502H/thesis-cti/backend/tickets/observable_extractor.py), and [`ObservableNormalizer`](file:///C:/CT502H/thesis-cti/backend/tickets/observable_normalizer.py) preserve real TLDs (`.sh`, `.zip`, `.py`) while accurately extracting executables/scripts/paths/registry keys/command lines/access masks with clause-local context disambiguation and exact `char_span` alignment.
   - [`GroundingContractAdapter`](file:///C:/CT502H/thesis-cti/backend/application/integration/grounding_contract_adapter.py) derives all 6 authorized categories (`process_creation`, `process_access`, `registry_event`, `file_event`, `dns_query`, `network_connection`) conservatively without mutual shadowing or mandatory-field inflation.
4. **Workstream 4 — Validation, Prompt Trust & Bounded Revision (`B1-F01`, `B1-F02`):**
   - [`prompt_builder.py`](file:///C:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py) uses a category-neutral `required_fields` placeholder (`B1-F01`), wraps `validation_feedback` and `previous_draft_json` inside inert `<UNTRUSTED_SECURITY_DATA>` blocks with delimiter escaping, and rejects evaluation-only keys inside `previous_draft_json` (`B1-F02`).
   - [`DetectionSpecValidator`](file:///C:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) enforces single-category `C5` field scoping, `C8` explicit vs unknown compatibility semantics, `C9` `EXISTS` rejection, and category-specific `C10` field/value grounding.
   - [`draft_revision.py`](file:///C:/CT502H/thesis-cti/backend/detection_spec/draft_revision.py) adds bounded `T8`/`T9` clearing/alignment with `telemetry_scope_preservation()`.
5. **Workstream 5 — Replay & MDE File Mapping (`B1-F03`, `B1-F04`):**
   - [`app44d_mde_mapping.py`](file:///C:/CT502H/thesis-cti/backend/rule_execution/app44d_mde_mapping.py) implements conservative `map_mde_file_event()` and `MDEFileEventNormalizer` (mapping `Timestamp`/`TimeGenerated` to `EventTimestamp`, keeping `CreationUtcTime` `UNMAPPED` unless explicit `FileCreationTime` exists, rejecting conflicting/incomplete/malformed/non-path inputs, and blocking raw canonical passthrough overrides on MDE events).
   - [`ReplayWorkflowService`](file:///C:/CT502H/thesis-cti/backend/application/services/replay_workflow_service.py) removes the silent `deviceprocessevents.jsonl` fallback and `EQUALS` operator coercion, enforces exact frozen-case binding via `EXACT_LOGICAL_RULE_TO_CASE` + `authoritative_case_id`, and distinguishes `UNSUPPORTED_DATASET`, `MISSING_DATASET`, `NORMALIZATION_FAILURE`, `EXECUTION_FAILURE`, `NO_MATCH`, and `PASS`.

---

## 3. Deferred WP02A.4 Provider Requirement (Recorded Only — Not Implemented in B1)

As required by Section 9 of the B1 authorization, the following requirement is recorded for future `WP02A.4` planning and was **not** implemented during B1:
- **GroqCloud** is the user's preferred primary provider for the upcoming live integration pilot, subject to verified model availability and quota.
- **Gemini** remains a secondary provider for separate model-specific experiments.
- Groq integration must preserve WP02A.1 execution provenance.
- Research execution must pin provider and model.
- Automatic provider fallback must remain disabled for controlled scientific comparisons; any operational fallback must be explicit, auditable, and separately authorized.
