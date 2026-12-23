# AW09-WP02A.4-B2 — Runtime Generalization Readiness (Final Closure)

- **Condition Grammar**: Closed via deterministic lexer + recursive-descent parser in `validate_condition_expression_contract`, shared identically by `DetectionSpecValidator` (`C6`) and `DeterministicSigmaCompiler`.
- **Prompt Reproducibility**: Historical V1/V2/V3 prompt bytes and fingerprints (`historical_v1_v2_v3`) are preserved alongside the explicit `condition_aligned_v1` prompt version.
- **Six-Category Coverage**: Condition contract verified across all six authoritative telemetry categories (`process_creation`, `network_connection`, `file_event`, `registry_event`, `dns_query`, `process_access`) using controlled fixtures. This verifies condition-contract parity, not complete category-specific end-to-end LLM generation.
- **P01 Status**: Safely rejected under the aligned contract (`NEEDS_REVISION`, `C6=FAIL`, `C7=PASS` after R1 drops `T1059.001`, `CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`).
- **Live Authorization**: `NOT_GRANTED` (`external_llm_calls=0`, `scientific_cohort_eligible=false`).
