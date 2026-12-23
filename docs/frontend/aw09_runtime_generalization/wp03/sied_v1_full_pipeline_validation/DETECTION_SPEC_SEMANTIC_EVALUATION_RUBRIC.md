# Detection Specification Semantic Evaluation Rubric (Checkpoint B3)

**Purpose:** Independent human/researcher semantic evaluation rubric, separate from `C0` acceptance and `pySigma` syntax validity. All scores remain `PENDING_RESEARCHER_REVIEW` (never auto-approved).

| Dimension | Score Scale | Evaluation Criteria |
| --- | --- | --- |
| 1. Incident Understanding | `0–2` | Correctly identifies the threat behavior and relevant telemetry category. |
| 2. Detection Objective | `0–2` | States a clear, testable defensive objective aligned with the incident. |
| 3. Evidence Correctness | `0–2` | Every cited `evidence_id` accurately supports the claim made. |
| 4. Evidence Completeness | `0–2` | Uses all essential observed/reference evidence without dropping key signals. |
| 5. Logsource Applicability | `0–2` | `category` and `product` match the target telemetry stream. |
| 6. Predicate Correctness | `0–2` | Field names, operators, and values are semantically valid and non-contradictory. |
| 7. Predicate Completeness | `0–2` | Captures all essential behavioral facets (no single-field over-broadness). |
| 8. Boolean Condition Correctness | `0–2` | `AND`/`OR` composition accurately reflects single- or multi-observation logic. |
| 9. Reference Knowledge Utilization | `0–2` | Substantively uses CTI/KG guidance (not merely copying prior tags). |
| 10. Unsupported Claims | `Pass/Fail` | `Fail` if any ungrounded IOC, field, or behavior is asserted. |
| 11. Appropriate Abstention | `Pass/Fail` | Abstains when evidence is insufficient; does not abstain when valid predicates exist. |
