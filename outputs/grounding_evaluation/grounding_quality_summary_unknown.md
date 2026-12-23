# Grounding Quality Evaluation Report (UNKNOWN)

## 1. Experimental Scope & Denominator

| Scope Parameter | Value |
|---|---:|
| Provider Mode | `UNKNOWN` |
| Model Identifier | `N/A` |
| Eligible for Live LLM Analysis | `False` |
| Unique Tickets in Cohort | 12 |
| Total Generation Runs | 23 |
| Excluded Runs (Prior to Stage 8) | 23 |
| **Total Drafts Evaluated (Denominator)** | **0** |

## 2. Validation Outcomes

| Metric | Count | Rate (%) |
|---|---:|---:|
| **Verified (Pass Gate)** | 0 | **0.0%** |
| Needs Revision | 0 | 0.0% |
| Rejected | 0 | 0.0% |
| Unknown / Unclassified | 0 | 0.0% |
| **Total Validation Failures** | 0 | **0.0%** |

## 3. Grounding Error Rates & Taxonomy Breakdown

| Error Category | Drafts Affected | Draft Failure Rate (%) | Description |
|---|---:|---:|---|
| `EVIDENCE_CITATION` | 0 | 0.0% | Evidence ID missing, unknown, or top-level inconsistency |
| `FIELD_GROUNDING` | 0 | 0.0% | Required field or telemetry field not in authoritative context |
| `LOG_SOURCE_GROUNDING` | 0 | 0.0% | Log source product, service, or category ungrounded |
| `ATTACK_GROUNDING` | 0 | 0.0% | ATT&CK ID invalid, deprecated, or ungrounded in ticket |
| `CONDITION_OPERATOR` | 0 | 0.0% | Invalid condition identifier, logic syntax, or operator semantics |
| `INDICATOR_ACTIONABILITY` | 0 | 0.0% | Reporting source_context (URL/domain) misused as IOC selector |
| `UNSUPPORTED_CLAIM` | 0 | 0.0% | Explicit claim mismatch or indicator claim support gap |
| `ANTI_LEAKAGE` | 0 | 0.0% | Forbidden evaluation metadata or identity mismatch detected |

## 4. Unmeasurable Metrics Notice

- **arbitrary_semantic_claim_grounding**: `NOT MEASURABLE WITH CURRENT VALIDATOR OUTPUT (validator implements 4 explicit claim rules: ATT&CK technique mismatch, indicator value mismatch, indicator observation metadata gap, and process telemetry mismatch; general ungrounded natural language claims outside these rules cannot be distinguished from validator strings alone).`
- **anti_hallucination_guarantee**: `NOT MEASURABLE (validator enforces deterministic boundary gates but does not evaluate absolute semantic completeness).`