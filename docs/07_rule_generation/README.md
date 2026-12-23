# Rule Generation: Deterministic Sigma Compiler (Phase RULE-1)

**Implementation Status:** **IMPLEMENTED & VERIFIED**  
**Preceding Checkpoint:** [`336d54e`](file:///C:/CT502H/thesis-cti) (Frozen LLM-1.2B Grounded Detection Specification Baseline)  
**Primary Specification:** [`docs/07_rule_generation/RULE1_SIGMA_GENERATION.md`](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE1_SIGMA_GENERATION.md)  
**Test Suite:** [`tests/test_rule_generation.py`](file:///C:/CT502H/thesis-cti/tests/test_rule_generation.py) (41 passed)

---

## 1. Phase Overview & Objectives

Phase `RULE-1` establishes a deterministic compiler to translate verified `DetectionSpecification` objects into standardized, vendor-agnostic [Sigma](https://github.com/SigmaHQ/sigma) detection rules (YAML format).

```mermaid
flowchart TD
    subgraph SpecInput["Specification Lifecycle Gate"]
        V["VERIFIED Specification\n(authoritative input)"]
        NR["NEEDS_REVISION Specification\n(fails closed by default)"]
        DR["DRAFT / REJECTED Specification\n(fails closed)"]
    end

    V -->|"Authoritative Compilation\n(status: experimental)"| Compiler["Deterministic Sigma Compiler\n(DeterministicSigmaCompiler)"]
    NR -.->|"diagnostic_preview=true only\n(status: test, non-authoritative)"| Compiler
    NR -->|"Default (diagnostic_preview=false)"| FailClosed["Fail Closed\n(INVALID_SPECIFICATION)"]
    DR --> FailClosed

    Compiler --> SigmaYAML["Internally Validated Sigma Rule\n(Canonical YAML - Supported RULE-1 Subset)"]
    Compiler --> Manifest["Provenance Manifest\n(SigmaCompilationManifest)"]
    SigmaYAML --> PySigma["pySigma Backend Conversion\n(Splunk SPL - RULE-3)"]
    PySigma --> Replay["Telemetry Replay / Execution\n(Alert Generation - RULE-4)"]
    Replay --> EvalEngine["Experimental Rule Evaluation\n(TP, FP, FN, Precision, Recall, FPR - RULE-5)"]
```

---

## 2. System Components

1. **Deterministic Sigma Compiler ([`backend/rule_generation/sigma_compiler.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_compiler.py)):**  
   Translates `selection_conditions`, `filters`, `log_source`, and boolean `condition` expressions directly into standardized Sigma detection blocks, guaranteeing deterministically serialized Sigma YAML conforming to the internally supported RULE-1 subset without heuristic text hallucination.
2. **Typed Domain Model ([`backend/rule_generation/sigma_models.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_models.py)):**  
   Pydantic models for `SigmaRule`, `SigmaDetection`, `SigmaLogSource`, `SigmaCompilationManifest`, and `SigmaCompilationResult`.
3. **Deterministic YAML Serializer ([`backend/rule_generation/sigma_serializer.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_serializer.py)):**  
   Enforces canonical key order, 2-space indented sequences, and LF line endings.
4. **Internal Structural Validator ([`backend/rule_generation/sigma_validator.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_validator.py)):**  
   Validates round-trip serialization, internal Sigma structural rules for the supported subset, and thesis semantic invariants (no dropped predicates, no invented values, 100% evidence grounding coverage, separation of limitations from falsepositives).
5. **Experiment Artifacts ([`outputs/rule_generation/`](file:///C:/CT502H/thesis-cti/outputs/rule_generation/)):**  
   Deterministic output for representative threat cases (PowerShell encoded execution, Scheduled task persistence, C2 network beaconing).

---

## 3. Explicit Status & Scope Notice

> **Important Scientific & Engineering Clarification:**  
> RULE-1 establishes deterministic, vendor-neutral Sigma rule synthesis, condition syntax preservation, and provenance tracking.  
> RULE-1 validation is an **internal structural validation for the supported RULE-1 Sigma subset**. Formal external SigmaHQ schema compliance and AST equivalence checking belong to Phase RULE-2.  
> Operational SIEM telemetry replay (alerts) and detection evaluation (Precision, Recall, FPR) are deferred to Phases RULE-4 and RULE-5.

---

## 4. Cross-References

- Detailed Specification (RULE-1): [`RULE1_SIGMA_GENERATION.md`](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE1_SIGMA_GENERATION.md)
- External Conformance Validation (RULE-2): [`RULE2_SIGMA_CONFORMANCE.md`](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE2_SIGMA_CONFORMANCE.md)
- Backend Translation & Schema Compatibility (RULE-3): [`RULE3_BACKEND_SCHEMA_COMPATIBILITY.md`](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE3_BACKEND_SCHEMA_COMPATIBILITY.md)
- Telemetry Replay & Execution (RULE-4): [`RULE4_TELEMETRY_REPLAY.md`](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE4_TELEMETRY_REPLAY.md)
- Grounded Specification Contract: [`LLM1_DETECTION_SPEC.md`](file:///C:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md)
- Current Project Status: [`CURRENT_STATUS.md`](file:///C:/CT502H/thesis-cti/docs/00_project_status/CURRENT_STATUS.md)
- Planned Evaluation Design: [`EXPERIMENT_DESIGN.md`](file:///C:/CT502H/thesis-cti/docs/08_evaluation/EXPERIMENT_DESIGN.md)
