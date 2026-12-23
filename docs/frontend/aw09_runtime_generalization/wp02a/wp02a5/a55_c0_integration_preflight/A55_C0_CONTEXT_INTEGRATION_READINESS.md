# A5.5-C0 Minimal Context Integration Readiness

**Adapter:** `build_context_integration_payload()` in `backend/detection_spec/integration_preflight_c0.py`  
**Contract Version:** `a55_c0_v1`

## 1. Existing Pipeline Mapping (No Parallel Generation Subsystem)

`DetectionContextAssembler` (`backend/detection_spec/context_assembler.py`), `DetectionGenerationContext` (`backend/detection_spec/context_models.py`), `DetectionSpecification` (`backend/detection_spec/detection_spec_models.py`), `prompt_builder.py`, and `DetectionSpecValidator` (`backend/detection_spec/detection_spec_validator.py`) are reused directly without creating a parallel generation subsystem.

`build_context_integration_payload(grounding_result)` projects `pre_generation_grounding_bundle` into the exact slots required for future A5.5-C1–C7 evaluation:

- `incident_observations`: Admitted records with `evidence_role == "observation"`.
- `source_backed_claims`: Admitted records with `evidence_role == "source_claim"`.
- `reference_guidance`: Admitted records with `evidence_role in {"reference_knowledge", "derived_evidence"}`.
- `narrative_detection_knowledge`: `narrative_support_items` (usable when `incident_verified_predicates_count == 0`).
- `typed_partial_constraints`: Predicate validations whose status is not `SUPPORTED` (preserving `INCOMPLETE_SUPPORT`, `INCOMPATIBLE_SCHEMA`, `REFERENCE_GUIDANCE_ONLY`).
- `verified_kg_relationships`: `kg_contributions` with verified path lineage.
- `evidence_ids_and_provenance`: Canonical provenance summaries (`evidence_id`, `source`, `source_record_id`, `evidence_role`, `epistemic_status`, `origin`).
- `unknowns_conflicts_and_abstentions`: Preflight `blocked_records` and `unsupported_and_abstention_records`.

## 2. Lifecycle Honesty

`serialized_to_llm` remains `False` in all C0 outputs; no external LLM generation or prompt dispatch is executed in C0.
