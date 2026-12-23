# Research Integration Trace & Controlled Ablation (Phase APP-3.6B)

---

## 1. Executive Summary

Phase **APP-3.6B** introduces an observable, reproducible Research Integration Trace and Controlled Ablation framework around the live research pipeline established in Phase APP-3.6A.

Its primary purpose is to make the thesis contribution:
- **VISIBLE:** Granular stage-by-stage execution metadata across all 12 generation stages.
- **TRACEABLE:** Direct provenance linking originating synthetic security telemetry, retrieved CTI evidence, multi-hop knowledge graph expansions, dual-channel fusion selections, grounded detection context, and compiled Sigma rules.
- **MEASURABLE:** Safe, observable quantitative metrics (candidate counts, traversed paths, fusion survivors, token availability).
- **COMPARABLE:** Rigorous, same-input controlled ablation contrasting `FLAT_RETRIEVAL_NO_KG` against `KG_ASSISTED` without conflating relational enrichment with empirical accuracy claims.

---

## 2. Scientific Boundaries and Non-Contamination Invariants

Phase APP-3.6B adheres strictly to RULE-5 scientific boundaries:
1. **Zero Ground-Truth Contamination:** `EvaluationLabelStore` is physically excluded from the generation runtime. `ResearchIntegrationTrace` prohibits fields such as `ground_truth_label`, `target_evidence_ids`, `expected_label`, `expected_match`, or `evaluation_answer`.
2. **Graph Scope Quarantine:** During runtime Knowledge Graph expansion, all traversed edges are strictly audited. Any edge carrying `scope == "EVALUATION_ONLY"` or `relation == "EVALUATED_AGAINST"` raises an immediate fail-closed error.
3. **Zero Chain-of-Thought / Prompt Exposure:** Private model reasoning, chain-of-thought traces, system prompts, and secret credentials (such as API keys) are strictly excluded from traces.
4. **Method D Claim Invariant:** Prior frozen research finding established that Runtime Knowledge Graph Method D preserved aggregate flat-retrieval quality on the 10-query reference set. For APP-3.6B, the supported claim is strictly: *"Under controlled same-input execution, KG_ASSISTED introduced additional relational candidates and traversal paths while the upstream flat retrieval result set remained unchanged by experimental design."* Furthermore: *"No retrieval-quality or detection-accuracy improvement is inferred from APP-3.6B because the synthetic live inputs do not provide independent relevance/holdout labels."*

---

## 3. Research Trace Schema

The structured trace is represented by `ResearchIntegrationTrace` (`backend/application/research_trace/trace_models.py`):

```json
{
  "trace_version": "1.0.0",
  "generation_run_id": "9713e1e6-6c15-4507-a8e5-a065aa17c616",
  "ticket_id": "TICKET-ABLATION-PS-001",
  "mode": "LIVE_GENERATION",
  "generation_architecture": "KG_ASSISTED",
  "generation_run_status": "COMPLETED",
  "created_at": "2026-11-04T13:26:39.813413",
  "st1": {
    "observable_count": 0,
    "observable_types": [],
    "normalized_observable_summaries": [],
    "severity": "high",
    "quality_gate_result": {}
  },
  "st2": {
    "canonical_entity_ids": [],
    "attack_technique_ids": [],
    "query_text": "Synthetic process_creation event on host WORKSTATION-042: ...",
    "grounded_reference_count": 0,
    "enrichment_status": "SUCCESS"
  },
  "retrieval": {
    "retrieval_status": "SUCCESS",
    "retrieved_count": 50,
    "top_evidence_ids": ["112171c3-...", "c41d9df4-..."],
    "evidence_items": [
      {
        "evidence_id": "112171c3-...",
        "source_dataset": "mitre_attack",
        "retrieval_score": 0.825,
        "rank": 1,
        "exact_match": false,
        "bm25_score": 12.4,
        "dense_score": 0.78,
        "rrf_score": 0.032
      }
    ]
  },
  "knowledge_graph": {
    "kg_execution_status": "EXECUTED",
    "seed_ids": ["112171c3-...", "c41d9df4-..."],
    "candidate_node_ids": ["ev_disc_01", "ev_disc_02"],
    "discovered_evidence_ids": ["ev_disc_01", "ev_disc_02"],
    "path_count": 16,
    "edge_count": 16,
    "bounded_hop_depth": 2,
    "path_explanations": ["seed -> REL -> candidate"],
    "traversed_edges": [
      {
        "source_node": "ev:112171c3",
        "relation": "correlates_with",
        "target_node": "ev:discovered_01"
      }
    ]
  },
  "fusion": {
    "fusion_status": "SUCCESS",
    "bundle_id": "550e8400-e29b-41d4-a716-446655440000",
    "supporting_evidence_ids": ["112171c3-...", "..."],
    "selected_evidence_count": 10,
    "candidate_count": 66,
    "provenance_summaries": [
      {
        "sources": ["mitre_attack", "cti_realm", "digitalside"],
        "count_by_source": {"mitre_attack": 6, "cti_realm": 4}
      }
    ]
  },
  "grounding": {
    "grounding_status": "GROUNDED",
    "required_fields": ["Image", "CommandLine"],
    "required_log_sources": ["process_creation"]
  },
  "context": {
    "context_status": "SUCCESS",
    "included_evidence_ids": ["112171c3-...", "..."],
    "included_attack_techniques": ["T1059.001"],
    "required_fields": ["Image", "CommandLine"],
    "required_log_sources": ["process_creation"],
    "evidence_item_count": 10,
    "bounded_token_estimate": "NOT_AVAILABLE"
  },
  "llm_draft": {
    "draft_status": "SUCCESS",
    "provider_class": "ControlledTestLLMProvider",
    "provider_mode": "CONTROLLED_TEST_PROVIDER",
    "model_identifier": null,
    "draft_generated": true,
    "draft_title": "Grounded Detection Rule for powershell.exe",
    "draft_evidence_ids": [],
    "draft_attack_technique_ids": ["T1059.001"]
  },
  "validation": {
    "validation_status": "VERIFIED",
    "confidence": 0.95,
    "validation_issue_count": 0,
    "public_validation_reasons": []
  },
  "sigma": {
    "rule_id": "49dc462e-30b7-5c03-8e26-fe682c18cd1b",
    "logical_rule_id": "LR-TICKET-ABLATION-PS-001",
    "version": 1,
    "status": "ACTIVE",
    "sigma_title": "Grounded Detection Rule for powershell.exe",
    "sigma_level": "SigmaLevel.HIGH",
    "sigma_logsource": {"category": "process_creation", "product": "windows"}
  },
  "conformance": {
    "external_validation_status": "CONFORMANCE_VERIFIED",
    "parser_status": "PASS",
    "schema_status": "PASS",
    "error_count": 0,
    "warning_count": 0
  },
  "failure": null
}
```

---

## 4. Storage and Serialization Architecture

Traces are built dynamically without requiring schema migrations or new database tables:
1. **Relational Foundation:**
   - `GenerationRunRecord`: Top-level run state, execution mode, generation architecture, timing, error codes.
   - `GenerationStepRecord`: Granular execution audit trail for each of the 12 stages with stage-specific `step_metadata` JSON.
   - `EvidenceSnapshotRecord`: Pointers to fused evidence bundles, top evidence identifiers, and KG mode flags.
   - `DetectionSpecificationRecord`: Deterministically verified specifications and validated confidence.
   - `SigmaRuleRecord` & `ValidationRunRecord`: Immutable rule versions, manifest, pySigma parse status, schema conformance.
2. **Deterministic Serialization:**
   - Exported to `outputs/app/research_traces/<generation_run_id>.json`.
   - Keys sorted alphabetically (`sort_keys=True`) with 2-space indentation.

---

## 5. Controlled Ablation Framework

The controlled ablation runner (`AblationRunner`) evaluates the exact same synthetic security event across two distinct generation architectures under invariant conditions:

```mermaid
flowchart TD
    Input["Synthetic Security Event\n(e.g., Case 01 PowerShell)"] --> FP["SHA-256 Input Fingerprint Verification"]
    FP --> ArchA["Architecture A:\nFLAT_RETRIEVAL_NO_KG"]
    FP --> ArchB["Architecture B:\nKG_ASSISTED"]
    
    ArchA --> RetA["Hybrid Retrieval (Top-50)"]
    RetA --> SkipKG["No KG Expansion\n(NOT_AVAILABLE_FLAT_RETRIEVAL)"]
    SkipKG --> FuseA["Evidence Fusion\n(Flat Candidates Only)"]
    FuseA --> CtxA["Detection Context"]
    CtxA --> GenA["Deterministic Controlled LLM\n+ Spec Verification + Sigma Compile"]
    GenA --> TraceA["Trace A Reconstructed"]

    ArchB --> RetB["Hybrid Retrieval (Top-50)"]
    RetB --> RealKG["Runtime KG Expansion\n(Multi-Hop Method D Traversal)"]
    RealKG --> FuseB["Evidence Fusion\n(Flat + Graph Candidates)"]
    FuseB --> CtxB["Detection Context"]
    CtxB --> GenB["Deterministic Controlled LLM\n+ Spec Verification + Sigma Compile"]
    GenB --> TraceB["Trace B Reconstructed"]

    TraceA --> Comp["AblationComparison Engine"]
    TraceB --> Comp
    Comp --> Metrics["Safe Metrics Delta &\nScientific Claim Boundary Audit"]
```

### 5.1. Experimental Invariants Enforced
- **Same Input:** Verified via SHA-256 hash of `raw_content`.
- **Same Prepared CTI Catalog:** Identical 1,444 unified CTI evidence records.
- **Same Dense Embeddings:** Identical pre-computed `dense_cache.npz`.
- **Same Grounding Policy:** Identical `GroundingContractAdapter` telemetry schemas.
- **Same LLM Mode:** Identical `DeterministicControlledTestLLMProvider`.

---

## 6. Controlled Empirical Results

### 6.1. Case 01: Encoded PowerShell Process Creation
- **Fixture:** `scripts/fixtures/security_events/case_01_powershell_encoded.json`
- **Ticket ID:** `TICKET-ABLATION-PS-001`
- **Telemetry Schema:** `Image`, `CommandLine` (`process_creation`)

| Metric / Dimension | Architecture A (FLAT_RETRIEVAL_NO_KG) | Architecture B (KG_ASSISTED) | Delta / Relational Effect |
| :--- | :--- | :--- | :--- |
| **Retrieved CTI Items** | 50 | 50 | 0 (Identical flat retrieval baseline) |
| **KG Explored Candidates** | 0 | 16 | +16 candidates discovered via graph |
| **KG Discovered Paths** | 0 | 16 | +16 multi-hop relational paths |
| **Fusion Candidate Pool** | 50 | 66 | +16 candidates considered |
| **Fusion Selected Evidence**| 10 | 10 | Context budget preserved at top-10 |
| **Context ATT&CK Techniques**| `T1059.001` | `T1059.001` | Identical technique coverage |
| **Spec Verification Status**| `VERIFIED` (conf=0.95) | `VERIFIED` (conf=0.95) | Identical hard gate pass |
| **Sigma Conformance** | `CONFORMANCE_VERIFIED` | `CONFORMANCE_VERIFIED` | Both valid against pySigma |
| **Generation Run Status** | `COMPLETED` | `COMPLETED` | Both transitioned to `RULE_READY` |

### 6.2. Case 02: Scheduled Task Persistence
- **Fixture:** `scripts/fixtures/security_events/case_02_scheduled_task.json`
- **Ticket ID:** `TICKET-ABLATION-ST-002`
- **Telemetry Schema:** `Image`, `CommandLine` (`process_creation`)

| Metric / Dimension | Architecture A (FLAT_RETRIEVAL_NO_KG) | Architecture B (KG_ASSISTED) | Delta / Relational Effect |
| :--- | :--- | :--- | :--- |
| **Retrieved CTI Items** | 50 | 50 | 0 (Identical flat retrieval baseline) |
| **KG Explored Candidates** | 0 | 16 | +16 candidates discovered via graph |
| **KG Discovered Paths** | 0 | 16 | +16 relational traversal paths |
| **Fusion Selected Evidence**| 10 | 10 | Preserved top-10 fusion survivors |
| **Spec Verification Status**| `VERIFIED` (conf=0.95) | `VERIFIED` (conf=0.95) | Deterministic compiler verified |
| **Sigma Conformance** | `CONFORMANCE_VERIFIED` | `CONFORMANCE_VERIFIED` | Valid pySigma schema |
| **Generation Run Status** | `COMPLETED` | `COMPLETED` | Both transitioned to `RULE_READY` |

### 6.3. Case 03: Network C2 Connection
- **Status:** `NOT_EXECUTED_IN_APP_3_6B`
- **Limitation Rationale:** The APP-3.5 security event simulator input producer currently lacks a network connection event generator. In accordance with thesis integrity rules, Case 03 was not fabricated.

---

## 7. Scientific Claims Analysis

### 7.1. Allowed & Empirically Supported Claims
1. **Relational Evidence Contribution & Final Selection:**
   > *"KG expansion added relational candidates, but no KG-only evidence survived final fusion selection."*
   *(Under Case 01 and Case 02, +16 relational candidates were explored and ranked during fusion, but direct evidence items retained top rank within the context budget; no claim of 'KG improved final evidence' is made).*
2. **Controlled Same-Input Invariant:**
   > *"Under controlled same-input execution, KG_ASSISTED introduced additional relational candidates and traversal paths while the upstream flat retrieval result set remained unchanged by experimental design."*
3. **Prior Method D Research Baseline (Frozen):**
   > *"Prior frozen research finding (Method D): Method D preserved aggregate flat-retrieval quality on the 10-query reference set."*
4. **Evaluation Isolation Verification:**
   > *"Zero EVALUATION_ONLY graph edges traversed (0 evaluation scopes accessed)."*

### 7.2. Unsupported Claims (Explicitly Rejected)
1. **Accuracy / Quality Improvement:**
   > *"No retrieval-quality or detection-accuracy improvement is inferred from APP-3.6B because the synthetic live inputs do not provide independent relevance/holdout labels."*
2. **Empirical Ground Truth Superiority:**
   > *"Higher detection accuracy (Precision/Recall/F1) - NOT claimed without empirical ground truth evaluation."*
3. **Universal Superiority:**
   > *"Universal superiority of KG-assisted rules - NOT claimed; both architectures compiled valid, conformant Sigma rules on Case 01 and Case 02."*

---

## 8. Verification and Test Evidence

| Test Suite | File | Tests | Coverage |
| :--- | :--- | :--- | :--- |
| **Trace Builder** | `tests/integration/test_research_trace_builder.py` | 1 | Reconstructs complete 12-stage trace, validates serialization and disk persistence. |
| **Isolation Audit** | `tests/integration/test_research_trace_isolation.py` | 11 | Fails on `ground_truth_label`, `expected_label`, `chain_of_thought`, API keys, and `EVALUATION_ONLY` graph edges. |
| **Case 01 Ablation**| `tests/integration/test_ablation_flat_vs_kg.py` | 1 | Same-input ablation on PowerShell event comparing Flat vs KG. |
| **Case 02 Ablation**| `tests/integration/test_ablation_case_02.py` | 1 | Same-input ablation on Scheduled Task event comparing Flat vs KG. |
| **Failure Traces** | `tests/integration/test_failed_run_trace.py` | 2 | Verifies partial traces on disabled LLM and rejected specifications without leaking stack traces. |
| **Scientific Validity** | `tests/integration/test_controlled_provider_scientific_validity.py` | 8 | Verifies generic deterministic command line policy, log-source fail-closed, model metadata isolation, NOT_AVAILABLE trace mode, Method D claim separation, and trace doc consistency. |

**Total Integration Tests:** 56 passed (100% PASS).
**Full Test Regression:** 755 passed (630 core + 50 API + 19 app + 56 integration).

---

## 9. Freeze Audit Summary

```
======================================================================
PHASE APP-3.6B FREEZE AUDIT SUMMARY
======================================================================
Research Baseline:           f38dd00
APP-2 Baseline:              2ff3ad7
APP-3 API Baseline:          Frozen REST Contract
APP-3.5 Simulator Baseline:  Frozen Event Adapter
APP-3.6A Runtime Baseline:   Frozen Research Runtime Loaders
Frozen Modules Modified:     0 (backend/tickets through rule_evaluation)
Public API Schemas Modified: 0
Regression Failures:         0 (630 core + 50 API + 19 app + 56 integration)
Total Passing Tests:         755 passed
Production DB Contamination: False (data/app.db does not exist)
VERDICT:                     APP-3.6B READY FOR FREEZE
======================================================================
```

