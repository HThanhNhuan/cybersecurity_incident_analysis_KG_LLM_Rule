# A5.5-C1 Existing Pipeline Entry Points & Residual Correctness Closure

## 1. Real Repository Entry Points Integrated

- **Ticket Normalization & Enrichment:** `NormalizedSecurityTicket` (`backend/tickets/ticket_models.py`), `TicketEnrichmentService.enrich()` (`backend/tickets/enrichment/ticket_enrichment_service.py`)
- **Hybrid Retrieval & Runtime Graph:** `RetrievalRuntimeLoader.load_retrieval_service()`, `RuntimeGraphLoader.load_v2_graph_service()`
- **Behavioral Linking & Traversal:** `BehavioralEntityLinker`, `run_behavioral_linking_and_v2_traversal()`
- **Complementary Fusion:** `ComplementaryKGFusionServiceR2` (`backend/fusion/complementary_kg_fusion_r2.py`), `SharedIDFReference`
- **Typed Grounding & C0 Preflight:** `TypedPredicateGroundingServiceR1` (`backend/detection_spec/typed_predicate_grounding_r1.py`), `IntegrationPreflightServiceC0` (`backend/detection_spec/integration_preflight_c0.py`)
- **Context Assembly & Prompt Serialization:** `EvidenceBundle` (`backend/fusion/fusion_models.py`), `DetectionContextAssembler.assemble()`, `DetectionPromptBuilder.build_prompt()` (`condition_aligned_v1`)
- **Specification Validation, Compilation & Sigma Validation:** `DetectionSpecification`, `DetectionSpecValidator`, `DeterministicSigmaCompiler`, `SigmaSchemaValidatorAdapter`, `PySigmaAdapter`
- **Integrated Orchestrator:** `IntegratedOfflinePipelineA55` (`backend/detection_spec/integrated_pipeline_a55.py`, version `a55_integrated_v1`)

## 2. Residual Verifier Blockers Closed (C1.2)

All 4 reviewer counterexamples on `Image equals alpha.exe AND CommandLine contains beta` are now rejected (`A55_C1_RESIDUAL_COUNTEREXAMPLE_TRACE.json`):
1. Replace `AND` with `OR` (`sel_0 or sel_1`) -> rejected via `_are_conditions_equivalent()` (`CONDITION_SEMANTIC_MISMATCH`).
2. Negate source-positive selection (`not sel_0 and sel_1`) -> rejected via `_are_conditions_equivalent()` (`CONDITION_SEMANTIC_MISMATCH`).
3. Unsupported filter referenced by condition (`flt_0` on `User`) -> rejected via `raw_filters` verification loop (`UNSUPPORTED_FILTER`).
4. Schema substitution (`process_creation` -> `sysmon`) -> rejected via `ap_logsource != schema_key` (`SOURCE_SCHEMA_MISMATCH`).

## 3. Lineage & Source Integrity Reconciliation (C1.3 & C1.5)

- Added `a52_r2_result["source_ticket_id"] == tid`, `discovered_evidence_ids` membership, `traversed_edges` membership, non-empty `source_record_ids`/`source_record_hashes`, and `lineage_status` validation (recognizing `VERIFIED`, `VALID`, `VERIFIED_ACTUAL_PATH`, `VERIFIED_ACTUAL_TRAVERSAL`).
- **Source Version Hashes (`typed_predicate_grounding_r1.py`):**
  - Original A5.4-R1 hash: recorded in `a54_r1_final_grounding_correctness/EVIDENCE_INTEGRITY_MANIFEST.json`
  - C0-modified hash: `4141c36779d180cfdec765e48f39f3fbae2b78fc05aa2f7a728f16bf9d10c9a5`
  - C1-updated hash: recorded in `a55_integrated_offline_evaluation/EVIDENCE_INTEGRITY_MANIFEST.json`
