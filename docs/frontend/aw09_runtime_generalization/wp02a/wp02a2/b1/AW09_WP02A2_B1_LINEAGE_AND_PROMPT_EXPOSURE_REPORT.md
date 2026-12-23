# AW09-WP02A.2-B1 — 6-Stage Lineage & Structured Prompt Exposure Report

**Document ID:** `AW09_WP02A2_B1_LINEAGE_AND_PROMPT_EXPOSURE_REPORT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B1`  
**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện

---

## 1. 6-Stage Evidence & Triple Lineage Architecture (`B0-F08`, `B0-F09`)

[`GenerationWorkflowService`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py) records two strictly separated ledgers into `GenerationStepRecord.step_metadata` and `EvidenceSnapshotRecord.summary_json`:

1. **Evidence-Item Ledger (`evidence_lineage`):** Tracks each evidence item across `DISCOVERED -> SELECTED -> INCLUDED -> SERIALIZED -> CITED -> VERIFIED` with canonical origin buckets:
   - `FLAT_ONLY`
   - `KG_ONLY`
   - `DUAL_ORIGIN`
   - `UNKNOWN_ORIGIN`
2. **Graph-Triple Ledger (`graph_triple_lineage`):** Tracks graph triples independently across `TRAVERSED -> SELECTED -> INCLUDED -> SERIALIZED`, with explicit `CITED = NOT_APPLICABLE` and `VERIFIED = NOT_APPLICABLE` because `DetectionSpecification` schemas cite `evidence_id`s rather than graph triples (`B0-F09`).

### Terminal & Missing-Data Semantics (`B0-F08`)
- **`NOT_RECORDED`:** Legacy/uninstrumented DB rows lacking Stage 4–9 lineage telemetry (`evidence_lineage_status = "NOT_RECORDED"`, `evidence_lineage = None`); never coerced to `0`.
- **`NOT_REACHED`:** Downstream stages (`CITED`, `VERIFIED`) when Stage 8 provider fails after prompt serialization (`CAPTURED_BEFORE_PROVIDER_FAILURE`).
- **`DRAFT_PARSE_REJECTED`:** Structured parse failure when LLM returns malformed JSON, preserving prompt-exposure serialization proof without promoting citations.
- **`NOT_VERIFIABLE`:** Existing validator rule validates context globally (e.g., `C8 log_source`) rather than per-evidence predicate support (`B0-F01`).
- **`NOT_APPLICABLE`:** Graph triple claim verification (`B0-F09`) and `FLAT_RETRIEVAL_NO_KG` quarantine status (`NOT_APPLICABLE_FLAT_ARM`).

---

## 2. Structured `<UNTRUSTED_SECURITY_DATA>` Verification (`B0-F02`, `B0-F07`)

Implemented in [`prompt_exposure_verifier.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/prompt_exposure_verifier.py):

1. **Strict Parsing Rejections:**
   - Rejects missing, empty, or multiple `<UNTRUSTED_SECURITY_DATA>...</UNTRUSTED_SECURITY_DATA>` blocks.
   - Rejects duplicate JSON object keys via `object_pairs_hook`.
   - Rejects duplicate conflicting `evidence_id` records and invalid schemas.
2. **Exact Content & Triple Verification (No `len >= 4` Substring Decoys):**
   - Verifies each serialized `evidence_items` entry against trusted `DetectionGenerationContext` content (`summary` / `raw_text` normalized matching), rejecting naive decoys (e.g., an ID appearing inside ticket description prose) while supporting valid short observables (`ps`, `-c`, `sc`).
   - Audits the parsed prompt JSON for forbidden leakage keys (`generation_architecture`, `origin`, `candidate_origin`, `final_score`, `graph_relevance_score`, `excluded_candidates`, `run_id`, timestamps).
3. **Separate Size & Usage Accounting:**
   - Reports `system_prompt_char_count`, `system_prompt_utf8_byte_count`, `user_prompt_char_count`, `user_prompt_utf8_byte_count`, `context_block_unicode_chars`, `context_block_utf8_bytes`, and `estimated_tokens_char_div_4` distinctly without conflating them with vendor-reported token usage.
4. **Offline Provider Envelope & Exception Persistence:**
   - Verified offline mocked outbound envelopes for Gemini (`system_instruction` / `contents`) and OpenAI (`instructions` / `input` / `model`) with `actual_external_dispatch_count = 0` (`envelope_verified = True` for both in [`wp02a2_b1_representative_lineage.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_representative_lineage.json)).
   - [`detection_spec_service.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_service.py) preserves `exc.serialized_prompt_evidence` on provider exceptions and stamps an independent `repair_invocation_id != invocation_id` if repair runs.

---

## 3. Observed Representative Offline Run (`case_01_powershell_encoded.json`)

From [`wp02a2_b1_representative_lineage.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/b1/wp02a2_b1_representative_lineage.json):

| Metric | `FLAT_RETRIEVAL_NO_KG` | `KG_ASSISTED` |
|---|---:|---:|
| Discovered (`FLAT_ONLY` / `KG_ONLY` / `DUAL_ORIGIN`) | `50 / 0 / 0` | `50 / 14 / 0` |
| Selected in Fusion (`FLAT_ONLY` / `KG_ONLY` / `DUAL_ORIGIN`) | `10 / 0 / 0` | `9 / 1 / 0` (`26553ac7-eab9-50da-9559-28fea3906d1f`) |
| Included in Context (`evidence_items_count` / `kg_triples_injected_count`) | `10 / 0` | `10 / 10` |
| Serialized Origin Counts (`FLAT_ONLY` / `KG_ONLY`) | `10 / 0` | `9 / 1` |
| Serialized Prompt Triples (`kg_prompt_injection_status`) | `0` | `10` (`KG_TRIPLES_INJECTED = 10`) |
| Context Block Size (Unicode chars / UTF-8 bytes) | `9,097 / 9,097` | `12,098 / 12,098` |
| Full User Prompt Chars / Est. Tokens (`chars // 4`) | `11,420 / 3,577` | `14,421 / 4,327` |
| Evidence Citations Verified (`B0-F01` strict) | `1` (`FLAT_ONLY`: `112171c3-76e6-523c-a544-986c28b45f0d`) | `1` (`FLAT_ONLY`: `112171c3-76e6-523c-a544-986c28b45f0d`) |
| Graph Triple Verification Status | `NOT_APPLICABLE` | `NOT_APPLICABLE` |
| Stage 5 Quarantine Eligibility | `true` (`NOT_APPLICABLE_FLAT_ARM`) | `false` (`INELIGIBLE_PROHIBITED_SCENARIO_OR_EVAL_MATERIAL`, `218` `benchmark_ground_truth` nodes detected) |
