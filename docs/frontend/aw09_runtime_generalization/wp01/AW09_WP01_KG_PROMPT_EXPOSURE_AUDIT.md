# AW09-WP01 — KG Treatment & Prompt Exposure Audit (WP01-C)

**Workstream:** `WP01-C — KG Treatment & Prompt Exposure Audit`  
**Execution Mode:** STRICT READ-ONLY AUDIT  
**Date (UTC):** `2026-12-02`

---

## 1. Execution Path Comparison: `KG_ASSISTED` vs. `FLAT_RETRIEVAL_NO_KG`

`GenerationWorkflowService` (`backend/application/services/generation_workflow_service.py`) branches at Stage 5 (`KG_COMPLETED`) based on `generation_architecture`:
- **`FLAT_RETRIEVAL_NO_KG`:** Sets `kg_mode = "SKIPPED"`, passes `expanded_result = None` to `EvidenceFusionService.fuse(...)`.
- **`KG_ASSISTED`:** Selects seeds from `HybridRetrievalService` top results (`seed_ids`), runs bounded 2-hop traversal in `GraphExpansionService` (`backend/graph/expansion/graph_expansion_service.py`) over `outputs/kg_v1_runtime/` (`15,418` nodes, `6,640` edges, `0` evaluation-only edges), emitting `discovered_evidence_ids` and `traversed_edges` into Stage 5 step metadata.

---

## 2. Five-Layer Audit: Traversal vs. Actual Prompt Exposure

### Layer 1: Graph Traversal (`KG_COMPLETED`) — **HAPPENS**
In run `108a4177-f33c-499b-871e-e77868ecddb8`, `GraphExpansionService` successfully traversed `48` edges / `34` paths from `20` seeds and identified `20` `kg_discovered_evidence_ids`.

### Layer 2: Evidence Fusion & Scoring (`EvidenceFusionService`, `backend/fusion/evidence_fusion_service.py:311-346`) — **BROKEN**
Inspection of `EvidenceFusionService` reveals the exact mathematical root cause dropping graph-discovered items:
1. Initial flat candidates carry valid `retrieval_score` (`bm25` + `dense` via RRF) and receive `0.40` retrieval weight (`fusion_config.py`).
2. At `backend/fusion/evidence_fusion_service.py:336-337`, newly `discovered_evidence_ids` returned by `GraphExpansionService` are initialized with **`retrieval_score = 0.0` and `graph_relevance_score = 0.0`** (only optional `method_d_candidates` dictionary inputs populate `graph_relevance_score`).
3. Consequently, purely KG-discovered evidence items lose `w_retrieval (0.40) + w_graph (0.25) = 0.65` of the fusion budget and rank strictly behind flat retrieval items, failing to clear the top `max_supporting_evidence = 10` cutoff.
4. **Database Verification Across All `46` `KG_ASSISTED` Runs in `data/app.db`:** Automated audit (`wp01_deep_db_audit.json`, key `kg_in_fusion_and_context_nonzero`) confirmed **`0 / 46` runs** had any overlap between `KG_COMPLETED.kg_discovered_evidence_ids` and `FUSION_COMPLETED.supporting_evidence_ids` or `CONTEXT_BUILT.included_evidence_ids`.

### Layer 3: Context Assembly (`DetectionContextAssembler`, `backend/detection_spec/context_assembler.py`) — **DROPS `graph_context`**
Although `EvidenceFusionService` populates `bundle.graph_context` (up to `max_graph_context_edges = 25`), `DetectionGenerationContext` (`context_models.py:1-107`) has **no `graph_context`, `kg_paths`, or `kg_triples` field**. `bundle.graph_context` is silently discarded before prompt serialization.

### Layer 4: Prompt Serialization (`DetectionPromptBuilder` & `GenerationWorkflowService:1069-1071`) — **ZERO KG TRIPLES**
- `GenerationWorkflowService:1070-1071` explicitly hardcodes `"kg_triples_injected_count": 0` and `"kg_prompt_injection_status": "KG_TRIPLES_INJECTED = 0"`.
- Cross-check with `docs/experiments/prospective_preflight/PAIRED_PROMPT_EXPOSURE_LEDGER.json`: in `EXP-PROSP-02` (`7` inspected tickets), **`6 / 7` tickets had `has_context_difference = false`** — identical `evidence_items` arrays (`char_delta` existed solely due to diagnostic metadata counters like `kg_candidate_count`), and on `TICKET-LIVE-E2E-002` the `2` added items (`c64b1655`, `c965d170`) were already flat retrieval ranks `12` and `9`!

### Layer 5: Citation & Grounding Contribution — **NONE OBSERVABLE**
Because neither KG-discovered evidence IDs nor serialized KG relation triples enter `DetectionGenerationContext` in runtime execution, **external LLM prompts in `KG_ASSISTED` and `FLAT_RETRIEVAL_NO_KG` are practically identical in detection-relevant content**. Any difference under a real LLM would be noise (`temperature` / network variance), and any claimed difference under `ControlledDemoLLMProvider` is zero/non-causal because `ControlledDemoLLMProvider` ignores evidence beyond index `[0]` fallback IDs.

---

## 3. Missing Instrumentation Required for a Scientifically Valid Paired LLM Experiment

1. **Propagate Graph Scores & Triples into Fusion and Context:** Populate non-zero `graph_relevance_score` for `discovered_evidence_ids` (or preserve dedicated KG budget slots in `EvidenceBundle`), add an explicit bounded `graph_paths` / `kg_triples` field to `DetectionGenerationContext`, and serialize it concisely in `<UNTRUSTED_SECURITY_DATA>`.
2. **Context-Diff Verification Gate:** Before calling an external LLM in a paired `A0 (FLAT)` vs. `A1 (KG_ASSISTED)` trial, assert programmatically that either serialized `evidence_items` IDs or `graph_paths` differ meaningfully (`assert_context_diff_excluding_telemetry`), logging `kg_unique_evidence_ids_exposed` and `kg_triples_injected_count`.
3. **Full Prompt & Provider Ledger Persistence:** Persist exact serialized prompt SHA-256, `persisted_system_prompt_text`, `persisted_user_prompt_text`, request/response IDs, latency, input/output/total tokens, validator outcomes, and cited `evidence_id` origin attribution (`FLAT_RETRIEVAL` vs. `KG_DISCOVERED_ONLY`) on every `generation_steps` / trial record.
4. **Non-Zero Variance Reporting & Statistical Power:** Include `>= 15–20` genuinely independent held-out multi-family tickets (process, file, registry, network, auth) with external live LLM execution and verified ground-truth labels rather than `ControlledDemoLLMProvider`.
