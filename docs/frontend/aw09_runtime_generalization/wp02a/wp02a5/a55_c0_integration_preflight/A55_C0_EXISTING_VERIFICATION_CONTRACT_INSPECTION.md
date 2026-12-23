# A5.5-C0 Existing Verification Contract Inspection

## 1. Canonical Models & Interfaces Inspected

- **`backend/detection_spec/detection_spec_models.py`**:
  - `DetectionSpecification` (`ticket_id`, `evidence_bundle_id`, `log_source: DetectionLogSource`, `selection_conditions: List[DetectionSelection]`, `filters: List[DetectionFilter]`, `condition: str`, `evidence_ids: List[str]`, `validation_status: ValidationStatus`).
  - `SelectionOperator` (`equals`, `contains`, `startswith`, `endswith`, `regex`, `in`, `exists`).
- **`backend/detection_spec/detection_spec_validator.py`**:
  - `DetectionSpecValidator` (`validate`, `validate_detailed`), `FORBIDDEN_EVALUATION_KEYS`, `_validate_operator_value_semantics`, `_has_actionable_indicator_evidence`.
- **`backend/detection_spec/context_models.py` & `context_assembler.py`**:
  - `DetectionGenerationContext`, `ContextEvidenceItem`, `ContextGraphPathItem`, `DetectionContextAssembler.audit_forbidden_evaluation_metadata`.
- **`backend/detection_spec/prompt_builder.py`**:
  - `PROMPT_VERSION_CONDITION_ALIGNED_V1`, `SYSTEM_PROMPT_TEMPLATE`, `FORBIDDEN_REPAIR_LEAKAGE_KEYS`.
- **`backend/rule_validation/schema_validator_adapter.py`**:
  - `SigmaSchemaValidatorAdapter` (`schemas/sigma-detection-rule-schema.json`).
- **`backend/detection_spec/typed_predicate_grounding_r1.py`**:
  - `TypedPredicateGroundingServiceR1` (`preflight_validate`, `ground_typed_detection_support`, `verify_proposed_detection_spec`).

## 2. Counterexamples Reproduced & Closed

| # | Counterexample (on `Image equals alpha.exe and CommandLine contains beta`) | Pre-C0 Defect | Post-C0 Result (`A55_C0_POSTGEN_COUNTEREXAMPLE_TRACE.json`) |
|---|---|---|---|
| 1 | `CommandLine contains alpha.exe` | Substring check matched `CommandLine` & `alpha.exe` across separate clauses | Rejected (`accepted=False`, `UNGROUNDED_PROPOSED_PREDICATE_IN_CITED_EVIDENCE`) |
| 2 | `Image contains alpha.exe` | Operator substitution not checked against source tuple | Rejected (`accepted=False`, `NO_ATOMIC_PREDICATE_SUPPORT`) |
| 3 | `Image equals ""` | Empty string matched substring `"" in cited_text` | Rejected (`accepted=False`, `status=INCOMPLETE_SUPPORT`, `EMPTY_OR_MALFORMED_VALUE`) |
| 4 | `condition="sel_0 and nonexistent"` | Condition references not validated | Rejected (`accepted=False`, `UNDECLARED_OR_INVALID_CONDITION_IDENTIFIER:nonexistent`) |
| 5 | Grounding bundle from `CE-01` verified against `CE-OTHER` | Missing ticket ID & fingerprint check in `verify_proposed_detection_spec` | Rejected (`accepted=False`, `TICKET_ID_MISMATCH`) |
