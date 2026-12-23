# WP03-A5 Two-Level Scientific Evaluation Rubric

## Level 1: Raw Model Proposal Quality (Pre-Verification)

Every future authorized model response MUST be preserved verbatim before verification, revision, or rejection and scored against independent ground truth on:
1. **Technique mapping:** Exact vs. hierarchical (parent-technique) ATT&CK ID match.
2. **Detection objective:** Alignment with the incident's threat behavior.
3. **Logsource selection:** Appropriate category/product/service for the incident telemetry.
4. **Field/operator/value correctness:** Accuracy of proposed predicates against ground truth.
5. **Condition correctness:** Semantic validity and Boolean alignment.
6. **Evidence grounding:** Citations trace to provided runtime `evidence_id`s without hallucinated IDs.
7. **Unsupported assertions:** Count of ungrounded or fabricated claims.
8. **Appropriate abstention:** Correct abstention on negative/benign/insufficient-evidence incidents.

*Note:* The bounded deterministic verifier (`a55_c0_v1`) is NOT equated with complete independent ground truth; a potentially valid narrative-derived raw proposal may remain unverifiable by the bounded verifier and is recorded separately.

## Level 2: Verified System Output Quality (Post-Gate)

Evaluated strictly after `IntegrationPreflightServiceC0` (`a55_c0_v1`), `DetectionSpecValidator`, identity binding, `DeterministicSigmaCompiler`, `SigmaSchemaValidatorAdapter`, `PySigmaAdapter`, and replay (when authentic fixtures exist, else `NOT_EVALUATED`). A raw proposal rejected by the verifier is never reported as a verified rule, and a rejected proposal is never counted as a successful abstention unless ground truth supports abstention.
