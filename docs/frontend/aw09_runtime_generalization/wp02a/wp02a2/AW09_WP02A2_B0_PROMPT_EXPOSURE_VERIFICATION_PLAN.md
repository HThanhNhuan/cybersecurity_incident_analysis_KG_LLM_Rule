# AW09-WP02A.2-B0 — Prompt Exposure & Paired Diff Verification Plan

**Document ID:** `AW09_WP02A2_B0_PROMPT_EXPOSURE_VERIFICATION_PLAN.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B0`  
**Execution Mode:** DESIGN ONLY (No production edits)

---

## 1. Why Current Substring Verification Fails Scientific Rigor

In [`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py#L1546-L1564), Stage 8 currently verifies prompt exposure using:
- `eid in user_prompt_text` (raw substring scan across the entire prompt string), and
- checking whether any 4-character `snippet in user_prompt_text` matches.

This has four fatal weaknesses:
1. **False Positives:** An evidence ID or short snippet appearing in free-text ticket descriptions, `repair_user_prompt` validation messages, or unrelated JSON keys matches `eid in user_prompt_text` even if omitted from `context.evidence_items`.
2. **Blind to KG Relational Context:** Never checks `graph_context` edges (`source_node_id`, `relation_type`, `target_node_id`) inside the prompt, instead hardcoding `kg_triples_injected_count = 0` at Stage 7 (L1081).
3. **Blind to Origin (`FLAT_ONLY` / `KG_ONLY` / `DUAL_ORIGIN`):** Cannot distinguish whether flat-only items vs KG-discovered items actually reached the serialized prompt.
4. **No Outbound Provider Payload Assertion:** Does not verify that what was parsed in `user_prompt` matches what `GeminiProvider` (`payload["contents"][0]["parts"][0]["text"]`) or `OpenAIResponsesProvider` (`request_kwargs["input"]`) actually queued for dispatch.

---

## 2. Deterministic Structured Prompt Verification Protocol

### 2.1 Step 1 — Parse `<UNTRUSTED_SECURITY_DATA>` Payload Block
Implement a shared deterministic verifier `verify_serialized_prompt_exposure(system_prompt: str, user_prompt: str)` (used by Stage 8 runtime telemetry AND offline verification tests):
1. Locate `<UNTRUSTED_SECURITY_DATA>` and `</UNTRUSTED_SECURITY_DATA>` delimiters in `user_prompt` (`USER_PROMPT_TEMPLATE`, [`prompt_builder.py:102-104`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_builder.py#L102-L104)). Fail closed with `UNTRUSTED_BLOCK_MISSING_OR_AMBIGUOUS` if missing or duplicated.
2. Unescape sanitized literal tags (`&lt;UNTRUSTED_SECURITY_DATA&gt;` / `&lt;/UNTRUSTED_SECURITY_DATA&gt;`) only if needed inside JSON string decoding (`json.loads()` directly parses the inner block emitted by `_sanitize_context_json`).
3. Parse strict JSON via `json.loads()` into `parsed_ctx`:
   - Extract `evidence_items`: verify each item is a dict with non-empty `evidence_id`, `candidate_origin`, and record whether substantive payload body (`len(str(raw_value or context or normalized_value).strip()) >= 4`) is present.
   - Partition serialized IDs cleanly into `serialized_flat_only_ids`, `serialized_kg_only_ids`, `serialized_dual_origin_ids`, and `serialized_empty_stub_ids`.
   - Extract `graph_context`: collect every triple `{source_node_id, relation_type, target_node_id, hop, confidence_tier, context_origin}`, validate zero `EVALUATION_ONLY` scopes, and count exact `kg_triples_serialized_count = len(graph_context)`.
   - Extract `grounded_attacks` IDs, `detection_context.required_fields`, and `detection_context.required_log_sources`.

### 2.2 Step 2 — Reconcile Context (`INCLUDED`) vs Serialized Prompt (`SERIALIZED`)
Verify set equality (`set(serialized_evidence_ids) == set(ctx_included_evidence_ids)` and `set(serialized_triples) == set(ctx_included_triples)`) and cross-check SHA-256 digests:
- `context_object_sha256`: canonical SHA-256 of prompt-pure `DetectionGenerationContext` (`assembled_at`, `bundle_generated_at`, `generated_at`, and non-prompt execution metadata excluded).
- `system_prompt_sha256`, `user_prompt_sha256`, `prompt_serialized_sha256`: exact UTF-8 prompt hashes.
- **Token/Char Metrics Separation:** Record exact integer `system_prompt_char_count`, `user_prompt_char_count`, `context_json_char_count`, and heuristic `estimated_tokens_char_div_4 = ceil(len(user_prompt_utf8) / 4)` separately from vendor-reported `prompt_tokens` (`None` unless external API returns usage).

### 2.3 Step 3 — Verify Provider Outbound Envelope Consistency (Offline Safe)
Using mocked HTTP / SDK transport doubles (`actual_external_dispatch_count == 0`, `external_execution_verified == False`):
- **Gemini Envelope ([`gemini_provider.py:492-503`](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py#L492-L503)):** Capture constructed JSON `payload`, assert `payload["system_instruction"]["parts"][0]["text"] == system_prompt`, `payload["contents"][0]["parts"][0]["text"] == user_prompt`, run `verify_serialized_prompt_exposure(...)` on the outbound `contents[0].parts[0].text`, and assert `telemetry.request_fingerprint_sha256` equals `compute_request_fingerprint(...)`.
- **OpenAI Envelope ([`openai_provider.py:508-515`](file:///c:/CT502H/thesis-cti/backend/detection_spec/openai_provider.py#L508-L515)):** Capture `request_kwargs`, assert `request_kwargs["instructions"] == system_prompt`, `request_kwargs["input"] == user_prompt`, run `verify_serialized_prompt_exposure(...)` on `request_kwargs["input"]`, and assert `telemetry.request_fingerprint_sha256` matches pre-dispatch canonical hash.
- **Repair Path (`REPAIR_DRAFT`, when executed):** Parse `<UNTRUSTED_SECURITY_DATA>` inside `repair_user_prompt` as well so repair calls are verified identically against `context_json`.

---

## 3. Paired-Arm Structural Diff Protocol (`FLAT` vs `KG_ASSISTED`)

To eliminate false diffs like `EXP-PROSP-02`'s telemetry-only `char_delta` ([`AW09_WP01_KG_PROMPT_EXPOSURE_AUDIT.md:34`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp01/AW09_WP01_KG_PROMPT_EXPOSURE_AUDIT.md#L34)), define `compare_paired_prompt_payloads(flat_user_prompt: str, kg_user_prompt: str)`:
1. Parse `<UNTRUSTED_SECURITY_DATA>` JSON from both prompts (`flat_ctx`, `kg_ctx`).
2. Compare non-content metadata (`context_provenance`, `evidence_bundle_summary` counters) **separately** from detection-substantive content (`evidence_items`, `graph_context`, `detection_context`, `grounded_attacks`, `ticket`).
3. Report:
   - `shared_evidence_ids`: IDs in both prompts (must preserve flat anchors unless displaced by valid higher-scoring item).
   - `kg_added_evidence_ids`: IDs in `kg_ctx.evidence_items` absent from `flat_ctx.evidence_items` (classified by origin: `KG_ONLY` vs `DUAL_ORIGIN`).
   - `kg_added_graph_triples`: edges in `kg_ctx.graph_context` (always `0` in `flat_ctx`).
   - `has_substantive_kg_prompt_diff`: `True` **if and only if** `len(kg_added_evidence_ids) > 0` OR `len(kg_added_graph_triples) > 0` OR non-empty diff in `detection_context` (`attack_techniques`, `required_log_sources`, `analytics`).
   - Assert **zero metadata-only false positive diffs**: when `has_substantive_kg_prompt_diff == False`, serialized `<UNTRUSTED_SECURITY_DATA>` JSON strings of `flat_ctx` and `kg_ctx` MUST be **byte-identical** (`flat_json == kg_json`)!
