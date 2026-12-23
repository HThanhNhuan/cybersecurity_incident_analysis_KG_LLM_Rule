# AW09-WP02A.2-B0 — Offline Test & Acceptance Verification Plan

**Document ID:** `AW09_WP02A2_B0_OFFLINE_TEST_AND_ACCEPTANCE_PLAN.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B0`  
**Machine-Readable Companion:** [`wp02a2_b0_proposed_acceptance_criteria.json`](file:///c:/CT502H/thesis-cti/docs/frontend/aw09_runtime_generalization/wp02a/wp02a2/wp02a2_b0_proposed_acceptance_criteria.json)  
**Execution Mode:** DESIGN ONLY (`0` external LLM API calls permitted during `WP02A.2`)

---

## 1. Offline Verification Strategy

All `WP02A.2` verification runs strictly offline in isolated temporary SQLite databases and deterministic fixture harnesses:
- **Zero Live HTTP Dispatch:** External vendor tests inspect `GeminiProvider` (`payload["contents"]`) and `OpenAIResponsesProvider` (`request_kwargs["input"]`) via mocked HTTP/SDK transports, asserting `actual_external_dispatch_count == 0` and `external_execution_verified == False`.
- **Historical Data Protection:** Never open `data/app.db` or frozen `outputs/**` in write mode during tests; run full SHA-256 baseline verification before and after execution.

---

## 2. Planned Test Suite (`WP02A.2` New & Extended Suites)

### 2.1 Unit & Component Tests
1. **`tests/unit/test_wp02a2_kg_fusion_and_context.py`**
   - **`T-KG-01` (Graph Score & Hop Propagation):** Exercises `GraphExpansionService` + `EvidenceFusionService` on hop-1 `DETERMINISTIC` (`conf=1.0`), hop-2 `DETERMINISTIC`, and `STRONG` (`conf=0.7`) discoveries across both `GRAPH_DISCOVERED` and `DUAL` items. Verifies exact `graph_relevance_score`, non-zero `component_graph`, true BFS `hop` on `GraphContextItem`, `max_graph_context_edges` cap across `traversed_edges`, and `EVALUATION_ONLY` fail-closed assertion.
   - **`T-KG-02` (Relevance-Gated Admission Without Blind Displacement):** Confirms high-relevance 1-hop KG discoveries compete into `supporting_evidence` while low-relevance off-topic 2-hop KG discoveries are rejected (`BELOW_FUSION_BUDGET_CUTOFF` / `BELOW_KG_RELEVANCE_FLOOR`) rather than displacing `exact_match` flat anchors.
   - **`T-KG-03` (`DetectionContextAssembler` & `DetectionPromptBuilder`):** Verifies `graph_context` serialization inside `<UNTRUSTED_SECURITY_DATA>`, incident-edge prioritization, budget caps (`max_graph_context_items=12`, `max_graph_context_chars=4000`, `max_context_chars=32000`), exact excluded ID/edge diagnostics, integer `estimated_tokens_char_div_4`, and stripping of operational run-arm keys from prompt JSON.

2. **`tests/unit/test_wp02a2_prompt_exposure_verifier.py`**
   - **`T-EXP-01` (Structural Parse vs Naive Substring Decoy):** Injects an `evidence_id` string into ticket narrative or repair validation text while removing it from `context.evidence_items[]` -> `verify_serialized_prompt_exposure()` MUST report that ID as **NOT serialized** (`False`), proving false-positive elimination.
   - **`T-EXP-02` (Provider Outbound Envelope Parity):** Mocked `GeminiProvider` and `OpenAIResponsesProvider` calls verify exact equality between `DetectionPromptBuilder` output, outbound `payload["contents"][0]["parts"][0]["text"]` / `request_kwargs["input"]`, `request_fingerprint_sha256`, and parsed KG triples/IDs.
   - **`T-EXP-03` (Paired Prompt Diff Guard):** Verifies `compare_paired_prompt_payloads()` separates substantive evidence/triple deltas from telemetry counters and confirms byte-identical context JSON when KG adds zero selected items/triples.

### 2.2 Integration Tests (Isolated In-Memory / Temp SQLite DB)
3. **`tests/integration/test_wp02a2_lineage_and_claim_attribution.py`**
   - **`T-LIN-01` (Full 6-Stage Reconciliation):** Runs `GenerationWorkflowService` end-to-end with deterministic fake/controlled draft provider citing both `FLAT_ONLY` and `KG_ONLY` evidence IDs. Verifies 100% set accounting across `DISCOVERED -> SELECTED -> INCLUDED -> SERIALIZED -> CITED -> VERIFIED` in `GenerationStepRecord.step_metadata` (Stages 4–9), `EvidenceSnapshotRecord.summary_json`, `ResearchIntegrationTrace`, and `GenerationRunDTO`, plus fixed Stage 7 `context_truncation_diagnostics` & non-zero `kg_triples_injected_count`.
   - **`T-CLM-01` (Claim-Level Attribution Without Blanket Collapse):** Exercises:
     - Case A: Overall `VERIFIED` rule where `sel_1` cites `KG_ONLY` and `sel_2` cites `FLAT_ONLY` -> both `verified_kg_only_evidence_ids` and `verified_flat_only_evidence_ids` populated accurately.
     - Case B: Overall `VERIFIED` rule citing only `FLAT_ONLY` while `KG_ONLY` was serialized -> `verified_kg_only_evidence_ids == []` (`accepted_claims_citing_kg_only == 0`) even though spec status is `VERIFIED`.
     - Case C: Draft fails Stage 9 (`NEEDS_REVISION`) with `sel_1` (`ACCEPTED`, `FLAT_ONLY`) and `sel_2` (`REJECTED`, `KG_ONLY`) -> `verified_kg_only_evidence_ids == []`, while per-claim attribution preserves `rejected_claims_citing_kg_only == 1`.

### 2.3 Mandatory Negative Controls (`NC-1` .. `NC-5`)
| ID | Scenario | Mandatory Pass Assertion |
|---|---|---|
| **`NC-1`** | **Traversal Without Fusion Selection** | Stage 5 emits `discovered_evidence_ids`, but all fail fusion score cutoff (`selected_kg_only_ids == []`, `graph_context == []`) -> `INCLUDED=0, SERIALIZED=0, CITED=0, VERIFIED=0`. |
| **`NC-2`** | **Empty / Disconnected Graph** | Empty `RuntimeKnowledgeGraph` or isolated seed nodes -> `graph_context == []`, zero fabricated triples, clean flat fallback (`0` errors). |
| **`NC-3`** | **Sequential `KG_ASSISTED` -> `FLAT_RETRIEVAL_NO_KG` Isolation** | Run `KG_ASSISTED` then `FLAT_RETRIEVAL_NO_KG` sequentially on identical ticket sharing the singleton `ResearchRuntimeContainer` -> `FLAT` has `0` `GRAPH_DISCOVERED` items, `graph_context == []`, `kg_triples_injected_count == 0`, zero shared-state mutation. |
| **`NC-4`** | **Tight Char-Budget Pruning** | Run `DetectionContextAssembler` with `DetectionContextBudget(max_evidence_items=2, max_graph_context_items=2, max_context_chars=3500)` -> pruned IDs/edges are **absent** from parsed `<UNTRUSTED_SECURITY_DATA>` JSON and `prompt_serialized_evidence_ids`, and explicitly listed under `CHAR_BUDGET_PRUNED` / `MAX_EVIDENCE_ITEMS_CAP`. |
| **`NC-5`** | **Legacy DB Row Missing-Metadata Preservation** | Query synthetic/fixture legacy DB run missing `evidence_lineage` / `claim_attributions` via `TraceBuilder` and `GenerationRunDTO` -> emits `"NOT_RECORDED"` / `None` (never coerced to `0`, zero DB mutation). |

---

## 3. Existing Regression Suites & Binary Go/No-Go Gate

Prior to declaring `WP02A.2` ready for reviewer sign-off:
1. All `WP02A.2` unit/integration/negative-control suites pass (`0` failures, `0` skipped core assertions).
2. Existing regression suites pass (`test_app44b*`, `test_app44c*`, `test_app44d*`, `test_wp02a1*`, `test_research_trace_builder.py`, `test_stage8_provenance_and_field_grounding.py`, frontend vitest/build if DTO touched).
3. Protected baseline manifest verification reports `100%` SHA-256 equality (`0` modified/deleted protected files).
4. `WP02A.3` and `WP02A.4` remain unexecuted until explicit post-`WP02A.2` reviewer authorization.
