# AW09-WP02A.2-B0 — End-to-End Evidence & KG Lineage Contract

**Document ID:** `AW09_WP02A2_B0_EVIDENCE_LINEAGE_CONTRACT.md`  
**Work Package:** `SIGMAGEN — AW09-WP02A.2-B0`  
**Execution Mode:** DESIGN ONLY (No production edits)

---

## 1. Purpose

Define a deterministic, auditable, non-backfilling **6-stage lineage contract** across Stage 4–9 for every candidate evidence item (`evidence_id`) and Knowledge Graph relational triple (`(source_node_id, relation_type, target_node_id)`), with explicit origin classification (`FLAT_ONLY`, `KG_ONLY`, `DUAL_ORIGIN`), machine-readable exclusion reasons, claim-level verification attribution, and strict missing-vs-zero semantics.

---

## 2. Origin Taxonomy

Every tracked evidence item maps deterministically to one canonical origin class:

| Canonical Lineage Origin | Underlying `CandidateOrigin` / Source | Meaning |
|---|---|---|
| **`FLAT_ONLY`** | `CandidateOrigin.FLAT` | Retrieved by Stage 4 `HybridRetrievalService`; NOT rediscovered by Stage 5 KG expansion. |
| **`KG_ONLY`** | `CandidateOrigin.GRAPH_DISCOVERED` | Not in Stage 4 flat retrieval pool; discovered solely via Stage 5 `GraphExpansionService` traversal. |
| **`DUAL_ORIGIN`** | `CandidateOrigin.DUAL` | Present in Stage 4 flat retrieval **and** reached/corroborated via Stage 5 KG traversal. |
| **`UNKNOWN_LEGACY`** | Missing `candidate_origin` | Strictly reserved for historical DB rows prior to instrumentation (never coerced into `FLAT_ONLY` or `KG_ONLY`). |

Relational KG triples in `graph_context` carry their own edge-origin tag matching [`GraphContextOrigin`](file:///c:/CT502H/thesis-cti/backend/fusion/fusion_models.py#L31-L34): `METHOD_D_TRAVERSAL` vs `LOCAL_SUPPORTING_CONTEXT`.

---

## 3. Six-Stage Lineage State Machine

Every run tracks evidence IDs, KG triples, counts-by-origin, and dropped-item reasons across all six states:

| Lineage State | Pipeline Stage | Authoritative Record & Contract Fields | Zero vs. Missing Semantics |
|---|---|---|---|
| **1. `DISCOVERED`** | Stage 4 (`RETRIEVAL_COMPLETED`) & Stage 5 (`KG_COMPLETED`) | `flat_discovered_ids` (top-k flat pool), `kg_discovered_ids` (`discovered_evidence_ids`), `dual_overlap_ids` (`flat ∩ kg`), `traversed_edges` (`edge_key`, `hop`, `confidence_tier`, `graph_scope`). | `FLAT_RETRIEVAL_NO_KG` -> `kg_mode = "SKIPPED"`, `kg_discovered_ids = []` (`NOT_APPLICABLE_FLAT_ARM`). Stage 5 failed -> `STAGE_NOT_REACHED`. |
| **2. `SELECTED`** | Stage 6 (`FUSION_COMPLETED`) & `EvidenceSnapshotRecord` | `selected_evidence_ids` + per-origin arrays (`selected_flat_only_ids`, `selected_kg_only_ids`, `selected_dual_origin_ids`), `selected_graph_triples` (`hop`, `context_origin`), and `excluded_candidates` (`{evidence_id, origin, reason_code}`). | Historical rows missing origin lists -> `"MISSING_EXPOSURE_METADATA"`; never coerced to `0`. |
| **3. `INCLUDED`** | Stage 7 (`CONTEXT_BUILT`) | `included_evidence_ids` + per-origin arrays (`included_flat_only_ids`, `included_kg_only_ids`, `included_dual_origin_ids`), `included_graph_triples`, `excluded_from_context` (`{item_id, item_kind, origin, reason_code}`), `context_truncation_diagnostics`, `context_budget`. | Stage 7 failed (`APPLICATION_INTEGRATION_BLOCKER`) -> `"CONTEXT_BUILD_NOT_SUCCESSFUL"` (per `WP02A.1` correction). |
| **4. `SERIALIZED`** | Stage 8 (`DRAFT_GENERATED`) | Extracted directly by parsing `<UNTRUSTED_SECURITY_DATA>` JSON in the **actual dispatched `user_prompt` and provider payload**: `prompt_serialized_evidence_ids` (by origin), `prompt_evidence_body_included_ids`, `prompt_serialized_kg_triples`, `kg_triples_injected_count`, `kg_prompt_injection_status`, `prompt_verification_method = "STRUCTURED_UNTRUSTED_BLOCK_JSON_PARSE"`. | Pre-dispatch abort or `DRAFT_GENERATED` failure -> `"PROMPT_NOT_DISPATCHED"` / `"NOT_RECORDED"` depending on whether prompt build completed. |
| **5. `CITED`** | Stage 8 (`DRAFT_GENERATED`) parsed draft | `draft_evidence_ids` (set-union in draft) partitioned into `cited_flat_only_ids`, `cited_kg_only_ids`, `cited_dual_origin_ids`, `cited_unknown_ids`; plus per-component citation map (`selection_conditions`, `filters`, `attack_techniques`, `log_source`). | Schema/JSON parse rejection -> `draft_evidence_ids = []`, `citation_status = "DRAFT_PARSE_REJECTED"`. |
| **6. `VERIFIED`** | Stage 9 (`SPEC_VERIFIED`) | Origin-aware claim-level + spec-level ledger: `verified_claims_count`, `rejected_claims_count`, per-claim `ClaimVerificationAttribution` records (`component_type`, `component_id`, `decision`, `grounding_status`, `cited_evidence_ids`, `cited_origins`, `verified_origin_summary`), and `spec_verified_kg_only_ids` (only populated when `validation_status == "VERIFIED"` **and** at least one `ACCEPTED` claim cites that `KG_ONLY` ID). | Spec-level `REJECTED`/`NEEDS_REVISION` -> `verified_evidence_ids = []` (`SPEC_NOT_VERIFIED`), while individual accepted vs rejected claim attributions remain preserved for failure diagnostics! |

---

## 4. Standardized Exclusion & Rejection Reason Taxonomy

Every candidate evidence item or KG edge dropped between `DISCOVERED -> SELECTED -> INCLUDED -> SERIALIZED` MUST emit a structured reason code:

| Boundary | Code | Meaning |
|---|---|---|
| Stage 6 (`FUSION`) | `BELOW_FUSION_BUDGET_CUTOFF` | Ranked below `max_supporting_evidence` cutoff on `final_fusion_score`. |
| Stage 6 (`FUSION`) | `BELOW_KG_RELEVANCE_FLOOR` | Optional gated KG slot filter rejected weak/off-topic candidate. |
| Stage 6 (`FUSION`) | `DUPLICATE_CANONICAL_OBSERVATION` | Merged into an already-represented canonical/entity item. |
| Stage 6 (`FUSION`) | `EVALUATION_SCOPE_BLOCKED` | Rejected by runtime anti-leakage guard (`GraphScope.EVALUATION_ONLY`). |
| Stage 7 (`CONTEXT`) | `BENCHMARK_GROUND_TRUTH_FILTERED` | Excluded by `benchmark_ground_truth` role filter in `DetectionContextAssembler`. |
| Stage 7 (`CONTEXT`) | `MAX_EVIDENCE_ITEMS_CAP` | Exceeded `DetectionContextBudget.max_evidence_items`. |
| Stage 7 (`CONTEXT`) | `MAX_GRAPH_CONTEXT_ITEMS_CAP` | Exceeded `max_graph_context_items` or `max_graph_context_chars`. |
| Stage 7 (`CONTEXT`) | `DISCONNECTED_GRAPH_EDGE` | Edge not connected to retained evidence/techniques/entities under priority cap. |
| Stage 7 (`CONTEXT`) | `CHAR_BUDGET_PRUNED` | Popped during `_run_pruning_pass()` to satisfy `max_context_chars`. |
| Stage 8 (`PROMPT`) | `PAYLOAD_BODY_EMPTY_OR_TRUNCATED` | Evidence ID appeared in JSON stub without non-trivial body (`raw_value`/`context`/`normalized_value`). |
| Stage 8 (`PROMPT`) | `PROVIDER_NOT_DISPATCHED` | Run failed prior to prompt serialization or provider dispatch. |

---

## 5. Claim-Level Verification Attribution Schema (Stage 9)

Blanket `SPEC_VERIFIED = VERIFIED` cannot distinguish whether KG-discovered evidence supported an accepted detection predicate, was ignored, or only supported a rejected claim. Stage 9 extends `DetectionSpecValidator.validate_detailed()` / `GenerationWorkflowService` with:

```json
{
  "claim_attributions": [
    {
      "component_type": "selection_condition | filter | attack_technique | log_source",
      "component_id": "sel_1 | flt_1 | T1059.001 | log_source",
      "decision": "ACCEPTED | REJECTED",
      "grounding_status": "SUPPORTED | UNSUPPORTED | UNTRACEABLE | NOT_RECORDED",
      "cited_evidence_ids": ["ev_123"],
      "cited_origins": {"ev_123": "KG_ONLY"},
      "serialized_in_prompt_all": true,
      "decision_reason": "..."
    }
  ],
  "origin_verification_summary": {
    "accepted_claims_total": 3,
    "accepted_claims_citing_flat_only": 2,
    "accepted_claims_citing_kg_only": 1,
    "accepted_claims_citing_dual_origin": 1,
    "rejected_claims_total": 0,
    "rejected_claims_citing_kg_only": 0,
    "verified_kg_only_evidence_ids": ["ev_123"],
    "cited_but_unverified_kg_only_evidence_ids": []
  }
}
```

**Strict Promotion Invariant:** An `evidence_id` promotes to state `6. VERIFIED` (`verified_kg_only_evidence_ids` / `verified_flat_only_evidence_ids` / `verified_dual_origin_evidence_ids`) **if and only if**:
1. Overall run Stage 9 `validation_status == "VERIFIED"`, **AND**
2. At least one component claim citing that `evidence_id` has `decision == "ACCEPTED"`.

---

## 6. Persistence & API Readback Contract (No Schema Migrations)

All new lineage fields persist additively inside existing JSON columns (`GenerationStepRecord.step_metadata` Stages 4–9 and `EvidenceSnapshotRecord.summary_json`) and surface read-only through:
- `ResearchIntegrationTrace`: additive optional/defaulted lineage fields on `FusionTrace`, `ContextTrace`, `LLMDraftTrace`, `ValidationTrace`, plus an optional `evidence_lineage` summary ledger.
- `GenerationRunDTO` / `GenerationRunResponse` & `EvidenceSnapshotDTO`: additive nullable `evidence_lineage_status` (`"RECORDED"` | `"NOT_RECORDED"`) and `evidence_lineage` summary.
- **Zero Synthetic Backfill:** Existing rows in `data/app.db` (`54` runs) retain exact legacy `step_metadata` and read back `"NOT_RECORDED"` for missing post-`WP02A.2` fields.
