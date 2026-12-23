# Grounded Detection Specification Contract & Validation (Phase LLM-1 & LLM-1.1)

This document details the trust-boundary architecture, draft-specification decoupling, and deterministic validation engine of Phase LLM-1 and LLM-1.1 (`backend/detection_spec/`).

---

## 1. Architectural Trust Boundary

A core principle of the thesis is that Large Language Models are non-deterministic, untrusted reasoning engines. In Phase LLM-1.1, the system established an absolute trust boundary separating the untrusted model proposal from the authoritative, system-owned specification:

```
+-----------------------------------------------------------------------------+
|                      LLMDetectionSpecificationDraft                         |
|                     (Untrusted Model Proposal Space)                        |
|                                                                             |
|  PERMITTED MODEL-GENERATED FIELDS ONLY (12 Fields):                         |
|  - title                      - required_fields       - rationale           |
|  - detection_objective        - selection_conditions  - evidence_ids        |
|  - attack_techniques          - filters               - model_confidence    |
|  - log_source                 - condition             - limitations         |
|                                                                             |
|  STRICTLY FORBIDDEN FROM MODEL CONTROL:                                     |
|  x ticket_id                  x spec_hash             x validated_confidence|
|  x evidence_bundle_id         x validation_status     x validation_messages |
+-----------------------------------------------------------------------------+
                                       │
                                       ▼
+-----------------------------------------------------------------------------+
|                          DetectionSpecValidator                             |
|                 (Deterministic Grounding & Logic Gate)                      |
|                                                                             |
|  1. Structural Schema Validation: Validates all required fields & formats.  |
|  2. Evidence Grounding Check: Every cited ID must exist in evidence_map.    |
|  3. Log Source & Category Grounding: Must match valid telemetry taxonomy.   |
|  4. ATT&CK Technique Grounding: Must exist in context grounded techniques.  |
|  5. Observable Selector Grounding: Selectors must ground to valid IoCs.     |
|  6. Logic Syntax & Condition Parsing: Verifies boolean expressions.         |
|  7. Deterministic Confidence Assignment: Confidence is computed, not copied.|
+-----------------------------------------------------------------------------+
                                       │
                                       ▼
+-----------------------------------------------------------------------------+
|                           DetectionSpecification                            |
|                     (System-Owned Validated Artifact)                       |
|                                                                             |
|  - ticket_id (From Ticket)            - validation_status (VERIFIED / REVISE)|
|  - evidence_bundle_id (From Bundle)   - validation_messages (Audit trail)   |
|  - spec_hash (SHA-256 of canonical)   - validated_confidence (Calculated)   |
|  - draft (Validated proposal)         - created_at (System timestamp)       |
+-----------------------------------------------------------------------------+
```

---

## 2. Deterministic Validation Engine (`DetectionSpecValidator`)

The validator executes an exhaustive battery of deterministic rule checks:

1. **Top-Level & Component Evidence Grounding:**  
   Every evidence ID cited in `evidence_ids`, `attack_techniques[].evidence_ids`, `log_source.source_evidence_ids`, `selection_conditions[].evidence_ids`, and `filters[].evidence_ids` must exist in the context's `evidence_map`. Citing ungrounded IDs immediately results in `ValidationStatus.NEEDS_REVISION`.
2. **Log Source Taxonomic Grounding:**  
   The proposed `product`, `service`, and `category` must match legitimate enterprise log sources (e.g. Windows Sysmon/EventLog, Linux Auditd, Kubernetes Audit) or explicitly reference a grounded `AnalyticNode` / `TelemetrySourceNode`.
3. **MITRE ATT&CK Technique Alignment:**  
   Techniques must match regex `^T\d{4}(?:\.\d{3})?$` and be present in the grounded techniques of the context bundle.
4. **Observable Selector Grounding:**  
   Selection values (e.g. process names, IP addresses, hashes) must match extracted ticket observables or supporting evidence records.
5. **Condition Syntax Verification:**  
   The boolean `condition` string (e.g. `selection and not filter`) is parsed into an abstract syntax tree to ensure valid operator binding and reference to defined selections.
6. **System-Controlled Confidence Scoring:**  
   The model's self-reported `model_confidence` is treated as purely informative. The system calculates `validated_confidence` based on the objective validation outcome ($0.95$ for clean verification, degraded to $0.40$ or $0.00$ on defects).

---

## 3. Frozen Checkpoint

- **Head Commit:** [`62371b6`](file:///C:/CT502H/thesis-cti) (`feat(llm): freeze grounded detection specification baseline`)
- **Branch:** `research/llm-1-detection-spec`
- **Regression Suite:** 355 cumulative passing tests across repository at freeze.

---

## 4. Cross-References

- Context Hardening & Budgets: [LLM1_CONTEXT_HARDENING.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_CONTEXT_HARDENING.md)
- Live Provider Architecture: [LLM12_LIVE_PROVIDER.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PROVIDER.md)
- Live Pilot Findings: [LLM12_LIVE_PILOT.md](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM12_LIVE_PILOT.md)

