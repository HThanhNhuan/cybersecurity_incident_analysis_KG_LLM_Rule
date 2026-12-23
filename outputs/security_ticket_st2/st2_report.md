# Phase ST-2 / ST-2.1 / ST-2.2 / ST-2.3 Execution Report: Runtime-Safe Security Ticket Grounding & Pre-LLM Contract Hardening

**Document ID:** `outputs/security_ticket_st2/st2_report.md`  
**Pipeline Stage:** Runtime-Safe Grounding & Enrichment (Phase ST-2)  
**Status:** READY FOR FREEZE pending final review (100% Tests Passing: 67 ST-1 tests, 60 ST-2 tests, 36 EF tests, 126 KG tests, 289 cumulative tests)

## 1. Executive Summary

Phase ST-2 (including Phase ST-2.1 Reproducibility & Isolation Integrity Patch, Phase ST-2.2 End-to-End Canonical Hash Reproducibility Patch, Phase ST-2.3 Pre-LLM Ticket Contract Hardening, and Phase ST-2.3.1 Pre-Freeze Resource Boundary Patch) establishes the deterministic, runtime-safe grounding layer bridging ticket ingestion (`NormalizedSecurityTicket` from ST-1 / ST-1.1) and downstream hybrid retrieval (`HybridRetrievalService` v1.1).

```
RAW SECURITY INPUT (Browser Extension, Analyst Manual, Alert Replay)
       ↓
 ST-1 / ST-1.1 Ingestion Gate & Normalization (COMPLETED)
       ↓
 NormalizedSecurityTicket
       ↓
 [Phase ST-2 / ST-2.1 / ST-2.2 / ST-2.3: Runtime-Safe Grounding & Enrichment] (COMPLETED)
       ↓
 EnrichedSecurityTicket
       ↓ (enriched_ticket_to_retrieval_input adapter)
 Hybrid Retrieval v1.1 (BM25 + Dense + RRF) (COMPLETED)
       ↓
 Knowledge Graph Method D (Adaptive Expansion Tier-1) (COMPLETED / FROZEN)
       ↓
 EF-1 / EF-1.1 EvidenceBundle (COMPLETED)
       ↓
 LLM Detection Specification (PLANNED NEXT STAGE — NOT IMPLEMENTED)
```

### Core Scientific Questions & Empirical Findings:
1. **Can a normalized SecurityTicket be deterministically grounded against runtime-safe CTI/reference knowledge before hybrid retrieval?**
   - **Result:** Yes. Observables are deterministically matched against authentic runtime-safe evidence records (11,321 safe records indexed), authoritative canonical entities (1,412 deterministic entities indexed), and literal MITRE ATT&CK reference techniques (858 techniques indexed) with exact matching and provenance tracking.
2. **Can pre-retrieval enrichment maintain evaluation-label isolation under the implemented and tested runtime boundary and prevent benchmark-label leakage?**
   - **Result:** Yes. All benchmark ground-truth records (`evidence_role == benchmark_ground_truth`, 218 records) are physically isolated and rejected upon matching. Any ticket or argument containing forbidden evaluation keys fails closed immediately. Furthermore, real poisoning invariance testing (`test_evaluation_label_mutation_invariance`) empirically verifies that mutating an external `EvaluationLabelStore` produces zero change in runtime enriched output or hash under the tested runtime boundary.
3. **Is the canonical enrichment hash invariant across repeated ingestion executions of the same raw input?**
   - **Result:** Yes. The canonical enrichment hash excludes volatile processing timestamps and is reproducible across fresh executions of equivalent raw ticket input under identical runtime artifacts/configuration.
4. **Does the pre-LLM contract cleanly separate technical indicators from source context and ATT&CK references?**
   - **Result:** Yes. Observables are tagged with explicit `ObservableRole` (`INDICATOR`, `DERIVED_INDICATOR`, `SOURCE_CONTEXT`, `ATTACK_REFERENCE`), and the pre-LLM context view (`get_pre_llm_context()`) groups them into distinct semantic channels, preventing source URLs from deflating grounding coverage or confusing downstream detection engineering.

---

## 2. ST-2.1, ST-2.2 & ST-2.3 Additions & Invariant Enhancements

| Enhancement | Description | Verification Test |
|---|---|---|
| **Real Poisoning Invariance (ST-2.1)** | Empirically verifies runtime enrichment invariance under the tested external EvaluationLabelStore mutation. | `test_evaluation_label_mutation_invariance` |
| **Artifact-Level Provenance (ST-2.1)** | Extends `EnrichmentProvenance` with SHA-256 hashes of physical catalog, canonical entity, and STIX files, plus STIX dataset revision and sources used. | `test_enrichment_provenance_contains_artifact_hashes`, `test_artifact_hash_changes_when_runtime_catalog_changes`, `test_artifact_hash_stable_for_identical_runtime_inputs` |
| **ATT&CK Status Annotation (ST-2.1)** | Extends `AttackGrounding` with `revoked: bool` and `deprecated: bool` flags populated directly from STIX 2.1 properties without dropping techniques. | `test_attack_grounding_preserves_revoked_status`, `test_attack_grounding_preserves_deprecated_status` |
| **Direct Downstream Interoperability (ST-2.1)** | Directly verifies consumption of `EnrichedSecurityTicket` across `ExactMatchRetriever`, `QueryRouterService`, and `EvidenceFusionService`. | `test_exact_match_retriever_with_enriched_ticket`, `test_query_router_service_with_enriched_ticket`, `test_evidence_fusion_service_with_enriched_ticket` |
| **End-to-End Hash Reproducibility (ST-2.2)** | Excludes volatile processing timestamps (`created_at`, `enrichment_provenance.enriched_at`, `ingestion_provenance.captured_at`) from the canonical hash basis, ensuring deterministic hashes across fresh raw ingestions. | `test_same_raw_input_fresh_ingestion_produces_same_enrichment_hash`, `test_processing_timestamps_do_not_change_enrichment_hash`, `test_explicit_source_captured_at_policy` |
| **Timestamp Semantics Hardening (ST-2.3)** | Separates source event capture time (`captured_at: Optional[datetime]`) from backend ingestion processing time (`ingested_at: datetime`), keeping `created_at` as a backward-compatible alias. All excluded from hash basis. | `test_missing_captured_at_remains_none`, `test_ingested_at_always_present`, `test_explicit_captured_at_preserved`, `test_ingested_at_does_not_change_enrichment_hash` |
| **Observable Semantic Roles (ST-2.3)** | Adds `ObservableRole` (`INDICATOR`, `DERIVED_INDICATOR`, `SOURCE_CONTEXT`, `ATTACK_REFERENCE`) to `NormalizedObservable`. | `test_observable_semantic_roles_assigned_correctly` |
| **Pre-LLM Retrieval & Context Grouping (ST-2.3)** | Implements `build_pre_llm_context()` separating observables into `security_indicators`, `source_context`, `attack_references`, `grounded_entities`, and `grounded_attacks`. | `test_pre_llm_context_grouping_structure` |
| **Eligible Grounding Coverage Policy (ST-2.3)** | Excludes `SOURCE_CONTEXT` observables from the grounding coverage denominator, adding `eligible_grounding_observables`, `grounded_eligible_observables`, and `eligible_grounding_coverage`. Separates `attack_reference_count` and `grounded_attack_reference_count`. | `test_eligible_grounding_coverage_excludes_source_context`, `test_attack_reference_metrics_computed_separately` |
| **ATT&CK Authority Policy (ST-2.3)** | Enterprise ATT&CK STIX 2.1 is authoritative over legacy canonical display labels for techniques; stores outdated names under `legacy_display_name`. | `test_attack_stix_authority_over_legacy_canonical_display_name` |
| **DigitalSide Multi-Representation Diagnostic (ST-2.3)** | Annotates `source_family`, `correlation_group_id`, and `representation_count` on `GroundedEvidenceReference` for observability without confidence inflation. | `test_digitalside_multi_representation_diagnostic_annotation` |
| **Data Boundary Invariants (ST-2.3)** | Guarantees exact character span match `source_text[start:end] == raw_value` and telemetry context equality `ticket.telemetry.page_context == ticket.description`. | `test_char_span_exact_substring_match_url`, `test_char_span_exact_substring_match_ipv4`, `test_char_span_exact_substring_match_attack_id`, `test_ticket_telemetry_page_context_equals_description` |

---

## 3. Architecture & Components

The subpackage `backend/tickets/enrichment/` comprises:

| Component | File | Responsibilities |
|---|---|---|
| **Data Models** | `enrichment_models.py` | `MatchStrength`, `GroundedEvidenceReference` (with multi-representation fields), `GroundedEntity` (with supporting evidence IDs and legacy display name), `AttackGrounding` (with `revoked`, `deprecated`), `EnrichmentProvenance`, `EnrichmentQualityReport` (with eligible grounding metrics), `EnrichedSecurityTicket`. |
| **Configuration** | `enrichment_config.py` | `SecurityTicketEnrichmentConfig` with canonical paths, strict limits, default `allow_strong_grounding = False`, and deterministic SHA-256 config hashing (`53f0e4cd5d414a12...`). |
| **Evidence Index** | `runtime_evidence_index.py` | In-memory exact-match index over authentic safe evidence records. Computes physical catalog SHA-256. Isolates and rejects benchmark ground-truth records. Annotates correlation groups. |
| **Canonical Grounder** | `canonical_grounder.py` | Exact lookup against authoritative canonical entities. Computes physical canonical entities SHA-256. Filters strictly by `DETERMINISTIC` resolution strength (or `STRONG` if explicitly enabled). |
| **ATT&CK Grounder** | `attack_reference_grounder.py` | Deterministic MITRE ATT&CK STIX 2.1 technique parser. Computes physical STIX SHA-256 and extracts dataset revision (`Enterprise ATT&CK 19.2`). Preserves `revoked` and `deprecated` statuses. Strictly enforces zero semantic inference from free text. |
| **Enrichment Service** | `ticket_enrichment_service.py` | Main orchestration pipeline: enforces fail-closed evaluation isolation, runs grounding passes, applies ATT&CK STIX authority, deduplicates deterministically, computes quality diagnostics, and generates SHA-256 `enrichment_hash`. |
| **Serialization & Adapter** | `enrichment_serializer.py` | Deterministic serialization, content hashing (excluding volatile processing timestamps), `enriched_ticket_to_retrieval_input` adapter for downstream retrieval, and `build_pre_llm_context` view. |

---

## 4. Physical Artifact Provenance & Dataset Hashes

Physical file hashes recorded in `EnrichmentProvenance`:

| Artifact | Physical Path | SHA-256 Hex Digest |
|---|---|---|
| **Evidence Catalog Cache** | `outputs/retrieval_v1/evidence_catalog_cache.json` | `38da8610165f8b60cede57ae823bc057cde4fe2bf565285daa2e44be0529d366` |
| **Canonical Entities Index** | `outputs/v1_2_comparison/canonical_entities_v1_2.json` | `7869e006e10fc96b68990e4316e21ea55e0e52eb1f2aa8fb67d417610115b547` |
| **Enterprise ATT&CK STIX 2.1** | `datasets/attack-stix-data/enterprise-attack/enterprise-attack.json` | `c0c463e0c303f62bd7442a80c8ee2f9ea5f19c8268c50f9dcfd36d78a8d18985` |

- **ATT&CK Dataset Revision:** `Enterprise ATT&CK 19.2`
- **Runtime Sources Used:** `cti_realm`, `digitalside`, `enterprise_attack`, `mitre_attack`

---

## 5. Strict Negative Guardrails & Runtime Isolation Invariants

1. **Anti-Circularity (Pre-Retrieval Strictness):**
   - ST-2 precedes Hybrid Retrieval. It performs pure exact index lookup and does **not** call `HybridRetrievalService.retrieve`, `DenseRetriever`, `BM25Retriever`, `RRF`, `Method D reranking`, or `EvidenceFusionService`.
2. **Zero Semantic Inference:**
   - Free text mentions of tools ("PowerShell", "Mimikatz") without explicit IDs (`Txxxx`) are **never** inferred as techniques. Only literal IDs present in input or extracted observables are grounded.
3. **Fail-Closed on Evaluation Leakage:**
   - `EvaluationLabelStore` passed as an argument raises `TypeError`.
   - Any ticket or argument containing forbidden evaluation keys (`target_evidence_ids`, `expected_attack_ids`, `expected_target_entities`, `expected_analytics`, `expected_log_sources`, `ground_truth_label`, `benchmark_labels`, `evaluation_label_store`, `evaluation_store`) raises `ValueError`.
   - Arguments specifying `GraphScope.EVALUATION_ONLY` raise `ValueError`.
4. **Real Poisoning Invariance:**
   - Empirically verifies runtime enrichment invariance under the tested external EvaluationLabelStore mutation (outside mutations of `EvaluationLabelStore` produce 0% delta on runtime enriched tickets or enrichment hashes under the tested boundary).
5. **Resolution Strength Isolation:**
   - `allow_strong_grounding = False` by default. Only entities with `resolution_strength == DETERMINISTIC` are linked. Entities with `resolution_strength in ("NONE", "CANDIDATE")` are never linked.
6. **Downstream Retrieval Input Adapter Contract:**
   - `enriched_ticket_to_retrieval_input` emits `canonical_ids` containing exclusively `[e.canonical_entity_id for e in ticket.grounded_entities if e.match_strength == "DETERMINISTIC"]`. It never injects raw evidence IDs or evaluation scenario labels into `canonical_ids`.
7. **Downstream Polymorphic Compatibility:**
   - `EnrichedSecurityTicket` preserves polymorphic compatibility with `SecurityTicket`/`NormalizedSecurityTicket` and the tested downstream interfaces (`ExactMatchRetriever`, `QueryRouterService`, `EvidenceFusionService`).

---

## 6. Grounding Audit Across Benchmark Cases A through E

Audited via `outputs/security_ticket_st2/st2_grounding_audit.json`:

| Case | Scenario & Focus | Total Obs | Eligible Obs | Eligible Cov | Attack Refs | Grounded Ev | Grounded Ent | Grounded Atk | Hash (first 16 chars) | Outcome |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|---|
| **Case A** | Clean Full Grounding (IP `194.120.116.148`, domain `bitnami.com`, technique `T1059.001`) | 3 | 3 | **100.0%** | 1 / 1 | 12 | 2 | 1 | `dbca60d61510418b` | Complete multi-source grounding |
| **Case B** | Subtechnique & Tactics (`T1055.011`) | 1 | 1 | **100.0%** | 1 / 1 | 1 | 0 | 1 | `f5b7b73f900fb76f` | Resolved to parent `T1055` & tactics |
| **Case C** | Zero Semantic Inference ("PowerShell", "Mimikatz" text body) | 0 | 0 | **0.0%** | 0 / 0 | 0 | 0 | 0 | `98edc79d291d9b80` | Invariant verified: 0 attacks grounded |
| **Case D** | Unknown/Ungrounded IOCs (RFC 5737 IP & fake domain) | 2 | 2 | **0.0%** | 0 / 0 | 0 | 0 | 0 | `5e7b208e190d5683` | Graceful handling; 0% coverage diagnostic |
| **Case E** | Adversarial Fail-Closed (`target_evidence_ids`, `ground_truth_label`) | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | **REJECTED (Fail-Closed `ValueError`)** |

---

## 7. Verification & Test Suite Execution Results

All 60 ST-2 executable test cases passed:

```
tests/test_security_ticket_enrichment.py::test_benchmark_ground_truth_evidence_excluded PASSED
tests/test_security_ticket_enrichment.py::test_evaluation_label_store_not_accepted PASSED
tests/test_security_ticket_enrichment.py::test_evaluation_only_edges_never_used PASSED
tests/test_security_ticket_enrichment.py::test_expected_attack_ids_not_consumed_as_grounding PASSED
tests/test_security_ticket_enrichment.py::test_ground_truth_label_not_consumed PASSED
tests/test_security_ticket_enrichment.py::test_evaluation_label_mutation_invariance PASSED
tests/test_security_ticket_enrichment.py::test_poisoned_evaluation_labels_fail_closed PASSED
tests/test_security_ticket_enrichment.py::test_poisoned_evaluation_labels_do_not_change_enriched_ticket PASSED
tests/test_security_ticket_enrichment.py::test_observable_grounding_ipv4 PASSED
tests/test_security_ticket_enrichment.py::test_observable_grounding_domain PASSED
tests/test_security_ticket_enrichment.py::test_observable_grounding_hash PASSED
tests/test_security_ticket_enrichment.py::test_observable_grounding_url PASSED
tests/test_security_ticket_enrichment.py::test_observable_grounding_cve PASSED
tests/test_security_ticket_enrichment.py::test_unknown_ioc_graceful_handling PASSED
tests/test_security_ticket_enrichment.py::test_explicit_attack_technique_grounding PASSED
tests/test_security_ticket_enrichment.py::test_subtechnique_parent_resolution PASSED
tests/test_security_ticket_enrichment.py::test_tactic_reference_mapping PASSED
tests/test_security_ticket_enrichment.py::test_attack_grounding_preserves_revoked_status PASSED
tests/test_security_ticket_enrichment.py::test_attack_grounding_preserves_deprecated_status PASSED
tests/test_security_ticket_enrichment.py::test_text_non_inference_powershell PASSED
tests/test_security_ticket_enrichment.py::test_text_non_inference_mimikatz PASSED
tests/test_security_ticket_enrichment.py::test_deterministic_canonical_entity_grounding PASSED
tests/test_security_ticket_enrichment.py::test_candidate_canonical_entity_not_grounded PASSED
tests/test_security_ticket_enrichment.py::test_strong_canonical_entity_disabled_by_default PASSED
tests/test_security_ticket_enrichment.py::test_strong_canonical_entity_enabled_by_config PASSED
tests/test_security_ticket_enrichment.py::test_grounded_evidence_and_entity_deduplication PASSED
tests/test_security_ticket_enrichment.py::test_enrichment_provenance_preservation PASSED
tests/test_security_ticket_enrichment.py::test_enrichment_provenance_contains_artifact_hashes PASSED
tests/test_security_ticket_enrichment.py::test_artifact_hash_changes_when_runtime_catalog_changes PASSED
tests/test_security_ticket_enrichment.py::test_artifact_hash_stable_for_identical_runtime_inputs PASSED
tests/test_security_ticket_enrichment.py::test_enrichment_quality_report_metrics PASSED
tests/test_security_ticket_enrichment.py::test_deterministic_serialization PASSED
tests/test_security_ticket_enrichment.py::test_stable_enrichment_hash PASSED
tests/test_security_ticket_enrichment.py::test_retrieval_input_adapter PASSED
tests/test_security_ticket_enrichment.py::test_st1_field_preservation PASSED
tests/test_security_ticket_enrichment.py::test_polymorphic_security_ticket_compatibility PASSED
tests/test_security_ticket_enrichment.py::test_exact_match_retriever_with_enriched_ticket PASSED
tests/test_security_ticket_enrichment.py::test_query_router_service_with_enriched_ticket PASSED
tests/test_security_ticket_enrichment.py::test_evidence_fusion_service_with_enriched_ticket PASSED
tests/test_security_ticket_enrichment.py::test_synthetic_case_a_full_clean_grounding PASSED
tests/test_security_ticket_enrichment.py::test_synthetic_case_b_subtechnique_parent_tactics PASSED
tests/test_security_ticket_enrichment.py::test_synthetic_case_c_zero_semantic_inference PASSED
tests/test_security_ticket_enrichment.py::test_synthetic_case_d_candidate_or_unknown_graceful PASSED
tests/test_security_ticket_enrichment.py::test_synthetic_case_e_adversarial_fail_closed PASSED
tests/test_security_ticket_enrichment.py::test_same_raw_input_fresh_ingestion_produces_same_enrichment_hash PASSED
tests/test_security_ticket_enrichment.py::test_processing_timestamps_do_not_change_enrichment_hash PASSED
tests/test_security_ticket_enrichment.py::test_explicit_source_captured_at_policy PASSED
tests/test_security_ticket_enrichment.py::test_ingested_at_does_not_change_enrichment_hash PASSED
tests/test_security_ticket_enrichment.py::test_observable_semantic_roles_assigned_correctly PASSED
tests/test_security_ticket_enrichment.py::test_legacy_ticket_iocs_compatibility_preserved PASSED
tests/test_security_ticket_enrichment.py::test_pre_llm_context_grouping_structure PASSED
tests/test_security_ticket_enrichment.py::test_eligible_grounding_coverage_excludes_source_context PASSED
tests/test_security_ticket_enrichment.py::test_attack_reference_metrics_computed_separately PASSED
tests/test_security_ticket_enrichment.py::test_attack_stix_authority_over_legacy_canonical_display_name PASSED
tests/test_security_ticket_enrichment.py::test_canonical_entity_supporting_evidence_ids_exist_in_catalog PASSED
tests/test_security_ticket_enrichment.py::test_cti_realm_source_claim_used_while_benchmark_ground_truth_excluded PASSED
tests/test_security_ticket_enrichment.py::test_digitalside_multi_representation_diagnostic_annotation PASSED
tests/test_security_ticket_enrichment.py::test_edge_case_narrative_only_ticket_enrichment PASSED
tests/test_security_ticket_enrichment.py::test_edge_case_unknown_ioc_enrichment PASSED
tests/test_security_ticket_enrichment.py::test_edge_case_duplicate_ioc_enrichment PASSED
```

### Cumulative Regression Suite Verification:
| Test Suite | Module / Pattern | Tests Run | Result | Duration |
|---|---|:---:|:---:|:---:|
| **ST-2 Executable Suite (ST-2.0..ST-2.3)** | `tests/test_security_ticket_enrichment.py` | 60 | **60 PASSED** (100%) | 34.07s |
| **ST-1 Regression (ST-1.0..ST-2.3.1)** | `tests/test_security_ticket_ingestion.py` | 67 | **67 PASSED** (100%) | 0.27s |
| **Evidence Fusion Regression** | `tests/test_evidence_fusion.py` | 36 | **36 PASSED** (100%) | 0.18s |
| **Knowledge Graph Regression** | `tests/test_kg_*.py` (11 test files) | 126 | **126 PASSED** (100%) | 45.08s |
| **Total Cumulative Suite** | **All 4 Pipeline Stages** | **289** | **289 PASSED** (100%) | **0 Failures** |

---

## 8. Artifact Manifest

All Phase ST-2 artifacts are serialized in `outputs/security_ticket_st2/`:

| File | Classification | Description |
|---|---|---|
| `outputs/security_ticket_st2/st2_config.json` | Configuration | Frozen JSON configuration with SHA-256 hash (`53f0e4cd5d414a1242196bfcaa51cc7c4d454715beb948196d97feaa3f35336a`). |
| `outputs/security_ticket_st2/st2_enriched_ticket_schema.json` | Specification | Pydantic JSON schema of `EnrichedSecurityTicket` including grounding models, multi-representation diagnostics, and ST-2.3 quality metrics. |
| `outputs/security_ticket_st2/st2_sample_tickets.json` | Benchmark Samples | Serialized benchmark cases A through D with full grounding records and retrieval adapter dictionaries. |
| `outputs/security_ticket_st2/st2_grounding_audit.json` | Explainability | Detailed grounding audit traces and metrics across benchmark cases including physical artifact SHA-256 hashes. |
| `outputs/security_ticket_st2/st2_report.md` | Research Report | Authoritative Phase ST-2 execution report. |

---

## 9. Downstream Boundary & Future LLM Stage Notice

### LLM Detection Specification (PLANNED NEXT STAGE — NOT IMPLEMENTED)

Phase ST-2 and ST-2.3.1 establish strictly deterministic runtime grounding, resource boundaries, and enrichment. No ungrounded LLM inference, speculative behavior-to-ATT&CK mapping, or generative detection rule synthesis (Sigma/KQL) is performed within ST-1 or ST-2:
1. **Zero Generative Hallucination:** Ingestion and enrichment produce deterministic, tamper-evident outputs with cryptographic hashes and explicit evaluation-label isolation.
2. **Formal Stage Handoff:** Semantic attack inference, behavioral synthesis, and rule generation are strictly deferred to downstream components and planned LLM detection stages.

---

## 10. Authoritative Conclusion & Baseline Readiness

Phase ST-2 (incorporating ST-2.1, ST-2.2, ST-2.3, and ST-2.3.1) is **VERIFIED AND READY FOR FREEZE**. All 60 ST-2 tests and 67 ST-1 tests pass, maintaining 100% regression compatibility across all 289 cumulative tests.

**Authoritative Status:** **READY FOR FREEZE pending final review.**
