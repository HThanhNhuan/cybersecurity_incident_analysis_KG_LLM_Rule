# AW09-WP02A.0 — Final Design Review & Gate Summary

**Document ID:** `AW09_WP02A0_FINAL_DESIGN_REVIEW.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.0`  
**Status:** **`AW09_WP02A0_READY_FOR_REVIEW`**  
**Execution Mode:** Targeted investigation & design planning ONLY (`0` code edits, `0` UI edits, `0` DB mutations, `0` LLM API calls)  
**Date (UTC):** `2026-12-02`

---

## 1. Executive Decision Summary

All WP01 evidence limitations (`R01`, `R02`, `R03`) have been rigorously reconciled, and the minimal, non-disruptive engineering & scientific design package (`WP02A.1`–`WP02A.4`, Prospective Preregistration, `WP02B`/`WP02C` Dependency Boundaries, and Acceptance Test Matrix) is complete and packaged for reviewer sign-off before any source code changes begin.

---

## 2. Summary of Reconciled Addenda (`R01`–`R03`)

- **`R01` (46 `KG_ASSISTED` Runs):** `46/46` reached & passed `KG_COMPLETED` and `FUSION_COMPLETED`; `39/46` passed `CONTEXT_BUILT` (`7/46` stopped at `CONTEXT_BUILT`); `27/46` passed `DRAFT_GENERATED`. Splitting metadata cleanly: **`7/46` (`15.2%`)** did not reach `CONTEXT_BUILT`, **`6/46` (`13.0%`)** lacked exposure metadata lists (not counted as observed zero), **`33/46` (`71.7%`; `33/33` with complete metadata)** recorded confirmed `0` overlap & `0` external prompt exposure, and **`0/46`** had positive exposure or external serialized LLM exposure.
- **`R02` (Integrity Scope & Manuscript):** Original WP01 `949`-file manifests preserved untouched (`0` modifications/deletions). Expanded `WP02A.0` manifest (`977` files) closes the `12`-file `docs/research/app44d/` omission and indexes the `16` WP01 deliverables. Manuscript filename discrepancy resolved cleanly: only `scratch/thesis_reference/ThesisTemplate (2).docx` (`9,803,120` bytes, SHA-256 `722668bf...`, Revision 292) exists, matching `ThesisTemplate (2)(10).docx`.
- **`R03` (54 Application Runs Provider Provenance):** `28/54` (`51.9%`) confirmed `ControlledDemoLLMProvider` (`CONTROLLED_TEST_PROVIDER`), **`0/54`** confirmed external LLM, `13/54` (`24.1%`) generation not reached (`3` frozen imports + `10` earlier stage skips), and `13/54` (`24.1%`) failed at `DRAFT_GENERATED` without persisted provider/request metadata (`6` `LLM_GENERATION_DISABLED` + `7` `LLM_DRAFT_FAILED`). Offline Gemini & OpenAI pilots remain strictly separated.

---

## 3. Sequence of Proposed `WP02A` Implementation (Pending Approval)

1. **`WP02A.1` (Provider Strictness & Attempt Telemetry):** Lock down `LLMRuntimeFactory` against silent fallback to `ControlledDemoLLMProvider`, fix `/capabilities` status separation (`AVAILABLE` vs `CONTROLLED_ONLY`), capture full `ProviderExecutionTelemetry` (`requested_model`, `runtime_model`, `request_fingerprint_sha256`, `provider_request_id`, retries, usage, redacted errors) on both success and failure.
2. **`WP02A.2` (KG Exposure & 6-State Lineage):** Propagate hop/confidence `graph_relevance_score` + bounded `<= 3` KG-discovered evidence slots inside `EvidenceFusionService`, add incident-relevant `graph_context` serialization into `DetectionGenerationContext`, replace hardcoded `kg_triples_injected_count: 0`, and validate paired treatment contrast + 4 negative controls.
3. **`WP02A.3` (Grounding Expansion & Bounded R1 Repair):** Stop `.exe` domain false positives in `ObservableExtractor`, generalize `GroundingContractAdapter` to a multi-category registry (`process_creation`, `file_event`, `registry_event`, `network_connection`, `dns_query`, `process_access`), align `log_source.service` validator/prompt semantics without lowering verification rigor, and enable bounded 1-attempt `RepairPromptBuilder` backed by existing `draft_revision_attempts` table.
4. **Offline Gate + `WP02A.4` (Isolated Pilot):** Pass all new + existing unit/integration tests cleanly, then run bounded `<= 10`-request external LLM readiness pilot (`data/staging/wp02a4_pilot.db`) before unlocking `WP02B`/`WP02C` and `EXP-PROSP-GEN-01`.

---

## 4. Open Decisions Requiring Reviewer Sign-Off Before `WP02A.1`

1. **Primary Live Provider Target for `WP02A.4`:** Confirm whether `WP02A.4` readiness pilot should execute using **Gemini** (`GeminiProvider`), **OpenAI** (`OpenAIResponsesProvider`), or both (within the `10`-request total cap).
2. **`CapabilitiesResponse.live_generation.status` Enum String:** Confirm preferred status string when only `ControlledDemoLLMProvider` is active (`"CONTROLLED_ONLY"` vs `"LIMITED"` with `execution_mode="CONTROLLED_TEST_PROVIDER"`).
3. **`WP02A.1–A.3` Execution Authorization:** Confirm authorization to start writing code for `WP02A.1–A.3` (while holding `WP02B`, `WP02C`, and `WP02A.4` live calls gated until `WP02A.1–A.3` offline tests pass).

---

## 5. Protected-File Integrity Confirmation

All `977` protected repository paths in `wp02a0_before_fingerprints.json` were re-verified after authoring all `WP02A.0` design artifacts via `wp02a0_after_fingerprints.json`: **`977 / 977` exact matches (`0` modified, `0` missing, `0` added outside `docs/frontend/aw09_runtime_generalization/wp02a/design/`)**.
