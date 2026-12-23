# AW09-WP02A.4-B2 — Runtime Generalization Readiness Assessment

## 1. What Was Resolved

- **Validator/Compiler Condition Parity**: `DetectionSpecValidator` (`C6`) and `DeterministicSigmaCompiler` now enforce the exact same condition contract (`validate_condition_expression_contract`) across all 6 tested telemetry categories (`process_creation`, `network_connection`, `dns_query`, `file_event`, `registry_event`, `authentication`).
- **Prompt Contract Alignment**: `DetectionPromptBuilder` (`SYSTEM_PROMPT_TEMPLATE` Rule 7 and `USER_PROMPT_TEMPLATE` schema placeholder) now instructs the model to emit explicit boolean expressions over declared `selection_id` / `filter_id` values rather than bare `"selection"`.
- **Fail-Closed Bounded Revision**: `ControlledDeterministicRepairEngine` repairs only unambiguous single-selection `"selection"` aliases (0 filters) and refuses to guess ambiguous multi-selection or filtered boolean logic (`CONDITION_EXPRESSION_AMBIGUOUS_OR_UNREPAIRABLE`).

## 2. What Remains Out of Scope / Not Yet Verified

- **Additional Live Execution**: Not authorized in this work package (`external_llm_calls=0`, `allow_groq_https=False`). Whether `openai/gpt-oss-20b` (or another Groq model) adheres to Rule 7 in a live request has not been tested in live mode.
- **Scientific Cohort Eligibility**: `scientific_cohort_eligible=False`, `evidence_scope="INTEGRATION_DIAGNOSTIC_ONLY"`.
- **WP02B / WP03 Progression**: Held at stop gate `AW09_WP02A4_B2_CONDITION_CONTRACT_ALIGNMENT_READY_FOR_REVIEW`.
