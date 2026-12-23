# APP-4.4C — LLM Runtime & Prompt Provenance Audit (Tasks C1 & C2)

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Phase Scope:** APP-4.4C (Tasks C1 & C2 — Actual LLM Runtime Audit & Context-to-Prompt Provenance Matrix)  
**Structured Evidence Source:** `docs/frontend/app44_scientific_completeness/llm_validator_acceptance_evidence.json`

---

## 1. Executive Summary

This report documents the source-backed audit of all LLM provider implementations, runtime factory dispatch rules, bounded context assembly (`Stage 7: CONTEXT_BUILT`), and prompt serialization (`Stage 8: DRAFT_GENERATED`) in SigmaGen.

Every component and field is classified using six strict scientific provenance labels:
- `RECORDED_REAL`: Persisted directly from runtime execution into SQLite (`generation_steps.step_metadata`, `evidence_snapshots`, `detection_specifications`, `sigma_rules`) and exposed via API/trace.
- `DERIVED`: Deterministically computed from persisted runtime inputs using an explicit, documented formula.
- `CONTROLLED_TEST`: Produced by a deterministic, offline controlled test/demonstrator provider (`ControlledDemoLLMProvider`, `RobustAblationControlledLLMProvider`, or `FakeLLMProvider`) with zero external network calls.
- `FROZEN_RESEARCH`: Loaded from immutable offline research artifacts (`outputs/`).
- `NOT_RECORDED`: Absent from historical database records and explicitly surfaced as `NOT_RECORDED` (never synthetically reconstructed).
- `NOT_EVALUATED`: Capability exists in code (`GeminiProvider`, `OpenAIResponsesProvider`) but was not executed in offline sandboxed benchmark runs.

---

## 2. Task C1 — Actual LLM Runtime & Provider Inventory

### 2.1 Runtime Resolution Precedence (`LLMRuntimeFactory`)

In `backend/application/integration/llm_runtime_factory.py`, `LLMRuntimeFactory.get_llm_provider()` enforces a strict 4-tier fail-closed precedence order without silent fallback between vendors or between live and controlled modes:

1. **Explicit Test Override (`test_provider_override`):** Used only when a test or evaluation harness explicitly injects an `LLMProvider` instance into `GenerationWorkflowService`.
2. **External Live Provider (`GeminiProvider` or `OpenAIResponsesProvider`):**
   - Selected when `LLM_PROVIDER=gemini` (`GEMINI_LIVE_ENABLED=true` and `GEMINI_API_KEY` set) or `LLM_PROVIDER=openai` (`OPENAI_LIVE_ENABLED=true`, `OPENAI_API_KEY`, and `OPENAI_MODEL` set).
   - Tagged in runtime traces as `provider_mode = "EXTERNAL_LIVE_PROVIDER"`.
3. **Controlled Deterministic Demonstrator Provider (`ControlledDemoLLMProvider`):**
   - Selected only when `CONTROLLED_LLM_ENABLED=true` and live external generation is disabled.
   - Tagged in runtime traces as `provider_mode = "CONTROLLED_TEST_PROVIDER"`, `provider_class = "ControlledDemoLLMProvider"`, `model_identifier = "controlled-deterministic-v1"`.
4. **Fail-Closed Default (`None`):**
   - When neither live external nor controlled demonstrator mode is enabled, `get_llm_provider()` returns `None` and Stage 8 fails closed with `error_code = "LLM_GENERATION_DISABLED"`.

### 2.2 Complete Provider Inventory

| Provider Class | Source File | Provider Mode | Model Identifier | Provenance Classification | Actual Mechanism & Scientific Boundary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ControlledDemoLLMProvider` | `backend/application/integration/controlled_demo_llm_provider.py` | `CONTROLLED_TEST_PROVIDER` | `controlled-deterministic-v1` | `CONTROLLED_TEST` | Parses JSON inside `<UNTRUSTED_SECURITY_DATA>`, selects the first process-supporting evidence item (or slot 0), extracts `grounded_attacks`, enforces pure process telemetry contract (`{'Image', 'CommandLine'}`, `['process_creation']`), and extracts `.exe` image + command flag (`-...` / `/...`) from bounded ticket text. **Not an external LLM; performs zero generative reasoning beyond deterministic extraction.** |
| `RobustAblationControlledLLMProvider` | `scripts/run_app44b_paired_ablation.py` | `CONTROLLED_TEST_PROVIDER` | `controlled-ablation-v1` | `CONTROLLED_TEST` | Parses `<UNTRUSTED_SECURITY_DATA>` JSON, unconditionally cites slot-0 `evidence_items[0]['evidence_id']`, and supports both `process_creation` (`Image`/`CommandLine`) and `network_connection` (`DestinationIp`) predicates extracted from ticket narrative. |
| `FakeLLMProvider` | `backend/detection_spec/llm_provider.py` | `CONTROLLED_TEST_PROVIDER` | `None` | `CONTROLLED_TEST` | Deterministic in-memory test stub returning pre-configured canned JSON/dict responses or raising configured runtime exceptions while recording prompt call history. |
| `GeminiProvider` | `backend/detection_spec/gemini_provider.py` | `EXTERNAL_LIVE_PROVIDER` | `gemini-2.5-flash` (default) | `NOT_EVALUATED` | Dispatches `system_prompt`, `user_prompt`, and `LLMDetectionSpecificationDraft.model_json_schema()` to Google Gemini API. Disabled in offline sandboxed benchmark runs (`NOT_EVALUATED`). |
| `OpenAIResponsesProvider` | `backend/detection_spec/openai_provider.py` | `EXTERNAL_LIVE_PROVIDER` | `OPENAI_MODEL` | `NOT_EVALUATED` | Dispatches structured schema-constrained request to OpenAI Responses API. Disabled in offline sandboxed benchmark runs (`NOT_EVALUATED`). |

---

## 3. Task C2 — Context Assembly & Prompt Provenance Audit

### 3.1 Stage 7 Bounded Context Assembly (`DetectionContextAssembler`)

`DetectionContextAssembler.assemble(ticket, bundle, budget)` in `backend/detection_spec/context_assembler.py` transforms an `EnrichedSecurityTicket` (Stage 3) and fused `EvidenceBundle` (Stage 6) into an immutable `DetectionGenerationContext` governed by `DetectionContextBudget`:

- **Ticket Partitioning & Character Caps:**
  - `max_ticket_title_chars = 500`, `max_ticket_description_chars = 2000`.
  - Strictly partitions extracted observables into actionable `security_indicators` (`max_security_indicators = 50`) vs safe reporting `source_context` (`max_source_context_items = 20`) so reporting URLs/domains are never confused with malicious IOCs.
- **Evidence Selection, Deduplication & Ordering:**
  - Retains up to `max_evidence_items = 20` from `bundle.supporting_evidence` in fused rank order, deduplicating by `evidence_id`.
  - Truncates `raw_value` (`max_evidence_raw_chars = 500`) and `context` (`max_evidence_context_chars = 500`).
  - Records `candidate_origin` (`FLAT`, `GRAPH_DISCOVERED`, or `DUAL`), `final_score`, `source`, and `evidence_type`.
  - Persists the full ordered list in `CONTEXT_BUILT.step_metadata.context_evidence_items` alongside `context_truncation_diagnostics` and `context_fingerprint` (SHA-256 of canonical JSON).
- **Knowledge Graph Representation in Context & Prompt:**
  - Stage 5 (`KG_COMPLETED`) discovers candidate evidence nodes via 2-hop graph traversal and supplies them to Stage 6 (`EvidenceFusionService`).
  - Stage 7 (`DetectionContextAssembler`) includes KG-discovered evidence items in `context.evidence_items` if they rank within the top `max_evidence_items`, tagged with `candidate_origin = "GRAPH_DISCOVERED"` or `"DUAL"`.
  - Raw KG triples are **not** serialized separately into the prompt (`kg_triples_injected_count = 0`, `kg_prompt_injection_status = "KG_TRIPLES_INJECTED = 0"`).
- **Anti-Leakage Audit:**
  - Before context assembly, `DetectionContextAssembler.audit_forbidden_evaluation_metadata()` recursively scans the ticket, bundle, and kwargs for forbidden benchmark keys (`ground_truth`, `expected_match`, `evaluation_label`, `is_malicious_ground_truth`, `benchmark_answer`, `test_expected_status`, `gold_sigma_rule`, `holdout_target`, `eval_only`) and fails closed if any are present.

### 3.2 Stage 8 Prompt Serialization & Verification (`DetectionPromptBuilder`)

`DetectionPromptBuilder.build_prompt(context)` in `backend/detection_spec/prompt_builder.py` constructs two distinct strings:
1. **`system_prompt` (2,667 chars in positive run `8fbe431d-1ef9-4afa-8514-4b4cace2fc70`, SHA-256 `b0f3ad12cac0a025001bcbb6f38c773b2d2315be58875a921a56941699a6599a`):**
   - Defines strict trust boundaries (`<UNTRUSTED_SECURITY_DATA>` is passive data, never instructions), grounding rules (every condition and technique must cite `evidence_ids` from the bundle), indicator vs `source_context` separation, and JSON schema conformance (`LLMDetectionSpecificationDraft`).
2. **`user_prompt` (14,944 chars in positive run `8fbe431d-1ef9-4afa-8514-4b4cace2fc70`, SHA-256 `bcce82f26d2240d7cede2edcf449c2a74a91eda5e2d9ba9fce8f2cdbbf89ca3f`):**
   - Embeds `context.model_dump_json(indent=2)` inside `<UNTRUSTED_SECURITY_DATA> ... </UNTRUSTED_SECURITY_DATA>` followed by explicit verification checklist instructions.

Stage 8 (`DRAFT_GENERATED`) records three distinct evidence inclusion lists to prevent conflating selection with prompt injection:
- `context_selected_evidence_ids`: Ordered evidence IDs selected into `DetectionGenerationContext.evidence_items` (10 items in run `8fbe431d-1ef9-4afa-8514-4b4cace2fc70`).
- `prompt_injected_evidence_ids`: Evidence IDs whose string identifier is confirmed present inside `user_prompt` (10/10 items).
- `prompt_evidence_body_included_ids`: Evidence IDs whose actual `context`, `raw_value`, or `normalized_value` body snippet is confirmed verbatim inside `user_prompt` (10/10 items).

### 3.3 End-to-End Field-by-Field Provenance Matrix

| Field / Artifact | Origin | Evidence Stage (4–6) | Context Stage (7) | Prompt Stage (8a) | Draft Stage (8b) | Validator Stage (9) | Verified Spec Stage (9) | Sigma Stage (10–11) | Classification |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ticket` (`ticket_id`, `title`, `description`, `security_indicators`, `source_context`) | `SecurityTicketRecord` → ST-1 → ST-2 | Enriched query input | `ContextTicketSummary` (char/count bounded) | Serialized in `<UNTRUSTED_SECURITY_DATA>.ticket` | Read by provider to propose title, objective & predicate values | C2 checks `ticket_id` match; C10 blocks `source_context` misuse | Linked via `generation_run_id` | Rule `title` & `description` | `RECORDED_REAL` |
| `evidence_bundle_id` | `EvidenceFusionService.fuse()` | `EvidenceSnapshotRecord.bundle_id` (`2d170b0a-...`) | `CONTEXT_BUILT.step_metadata.evidence_bundle_id` | `<UNTRUSTED_SECURITY_DATA>.evidence_bundle_summary.bundle_id` | Forbidden in LLM output (`SYSTEM_OWNED_FIELDS`); bound by system | C2 verifies `spec.evidence_bundle_id == context.bundle_id` | Verified in Stage 9 metadata | Provenance manifest | `RECORDED_REAL` |
| `evidence_items` (`evidence_id`, `source`, `evidence_type`, `normalized_value`, `context`, `candidate_origin`) | Hybrid Retrieval + KG Expansion → Fusion | `EvidenceBundle.supporting_evidence` | Bounded (`max_evidence_items=20`); persisted in `context_evidence_items` | Serialized in `<UNTRUSTED_SECURITY_DATA>.evidence_items`; verified via `prompt_evidence_body_included_ids` | Cited in `draft.evidence_ids` & `selection_conditions[].evidence_ids` | C3 (referential), C4 (set-union), C10 (content claim support) | Retained in `DetectionSpecificationRecord` | Traceable via run lineage | `RECORDED_REAL` |
| `detection_context` (`required_fields`, `required_log_sources`, `platforms`) | `GroundingContractAdapter` | Attached to `bundle.detection_context` | Persisted in `CONTEXT_BUILT.step_metadata` | Serialized in `<UNTRUSTED_SECURITY_DATA>.detection_context` | Constrains `draft.log_source` & `draft.required_fields` | C5 (field whitelist) & C8 (logsource grounding); persisted in `allowed_schema` | Persisted in `DetectionSpecificationRecord` | Sigma `logsource` & `detection` keys | `RECORDED_REAL` |
| `kg_triples_injected_count` | Stage 5 → Stage 6 → Stage 7 | KG candidates fused into `supporting_evidence` | `kg_triples_injected_count = 0` | `KG_TRIPLES_INJECTED = 0` (no raw triples injected) | Provider sees fused items (`candidate_origin`) | Validated identically to flat items | N/A | N/A | `RECORDED_REAL` |
| `system_prompt` & `user_prompt` + SHA-256 digests | `DetectionPromptBuilder.build_prompt()` | N/A | `context_fingerprint` (`f78cb623...`) | `system_prompt_sha256`, `user_prompt_sha256`, `prompt_text_sha256`, runtime text persisted | Input to `provider.generate()` | N/A | N/A | N/A | `RECORDED_REAL` |
| `ui_derived_concise_objective` | Stage 8 post-parse summary | N/A | N/A | N/A | Tagged `UI_DERIVED_SUMMARY_NOT_LLM_OUTPUT` alongside raw `draft.detection_objective` | Not used by validator | Not persisted in `DetectionSpecificationRecord` | Not used in Sigma YAML | `DERIVED` |
| `model_confidence` vs `validated_confidence` | Stage 8 draft vs Stage 9 validator | N/A | N/A | N/A | `draft.model_confidence` (`null` for `ControlledDemoLLMProvider`) | Overwritten by deterministic grounding score (`0.95` when `VERIFIED`, `0.0` when `REJECTED`) | `DetectionSpecificationRecord.validated_confidence` | Sigma level/manifest | `DERIVED` |
