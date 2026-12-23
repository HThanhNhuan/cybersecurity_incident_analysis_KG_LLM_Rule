# Phase RULE-1: Deterministic Sigma Rule Generation

**Phase Status:** **IMPLEMENTED & VERIFIED**  
**Preceding Checkpoint:** [`336d54e`](file:///C:/CT502H/thesis-cti) (Frozen LLM-1.2B Grounded Detection Specification Baseline)  
**Implementation Modules:** [`backend/rule_generation/`](file:///C:/CT502H/thesis-cti/backend/rule_generation/)  
**Test Suite:** [`tests/test_rule_generation.py`](file:///C:/CT502H/thesis-cti/tests/test_rule_generation.py) (41 passed)  
**Cumulative Verification:** 439 tests passed (398 frozen + 41 RULE-1)

---

## 1. Architectural Principle & Motivation

A fundamental principle of this thesis architecture is that **an LLM must NEVER directly emit unconstrained raw Sigma YAML as the authoritative final detection rule**. Direct generation of syntax by generative models suffers from hallucinated fields, ungrounded IOCs, malformed YAML, incorrect modifier placement, and untraceable provenance.

Instead, the thesis enforces a two-stage generation pipeline:

```mermaid
flowchart TD
    ST["SecurityTicket\n(ST-1 / ST-2)"] --> EB["EvidenceBundle\n(Retrieval + KG + Fusion)"]
    EB --> DGC["DetectionGenerationContext\n(Bounded & Whitelisted)"]
    DGC --> LLM["LLM Synthesis\n(Structured JSON Draft)"]
    LLM --> DS["DetectionSpecification\n(Evaluated by DetectionSpecValidator)"]
    
    DS -->|validation_status == VERIFIED| Compiler["Deterministic Sigma Compiler\n(DeterministicSigmaCompiler)"]
    DS -.->|"NEEDS_REVISION + diagnostic_preview=true\n(non-authoritative preview)"| Compiler
    DS -->|"NEEDS_REVISION (default) / DRAFT / REJECTED"| FailClosed["Fail Closed\n(INVALID_SPECIFICATION)"]
    
    Compiler --> SigmaRule["Vendor-Neutral Sigma Rule\n(Canonical YAML - Supported RULE-1 Subset)"]
    Compiler --> Manifest["Provenance Manifest\n(SigmaCompilationManifest)"]
    SigmaRule --> Validator["Internal Structural Validator\n(SigmaRuleValidator)"]
```

### Core Pipeline Invariants
1. **Separation of Threat Reasoning and Syntax Compilation:**  
   The LLM is tasked only with threat behavioral synthesis into a strongly typed `DetectionSpecification`. The deterministic compiler translates verified specifications into deterministically serialized Sigma YAML conforming to the internally supported RULE-1 subset using explicit algorithmic mappings.
2. **Strict Determinism:**  
   For any identical `DetectionSpecification`, `compile(spec) == compile(spec)` holds true across ID generation, dictionary key ordering, tag ordering, reference ordering, and serialization.
3. **Zero Hallucination:**  
   The compiler cannot introduce any field, modifier, IOC value, ATT&CK tag, or metadata not present and grounded in the source specification.
4. **No Severity Inference & No Options Injection:**  
   The compiler does not conflate model or specification confidence (`validated_confidence`) with threat severity (`level`). `level` comes strictly from authoritative upstream severity (`context.ticket.severity`) if present, and is otherwise omitted. Compiler options cannot inject manual severity overrides.
5. **No False-Positive Guessing & Strict Provenance Closure:**  
   Generic detection limitations (which capture potential false negatives / blind spots) are never mapped to benign `falsepositives`. Furthermore, `falsepositives` is omitted from generated Sigma rules because the current `DetectionSpecification` schema contains no dedicated grounded benign false-positive field; compiler options cannot inject ungrounded benign scenario text.
6. **Complete Traceability:**  
   Every compiled detection predicate traces back to specific evidence IDs in an accompanying machine-readable manifest (`SigmaCompilationManifest`).
7. **Fail-Closed Execution:**  
   Unsupported operators, ungrounded predicates, malformed boolean conditions, or unverified input specifications fail closed immediately without heuristic guesswork.

---

## 2. Supported Sigma Subset

To ensure high-integrity compilation for thesis experiments, RULE-1 implements an explicit, vendor-neutral subset of the [SigmaHQ specification](https://github.com/SigmaHQ/sigma-specification):

| Sigma Field | Type | Required in RULE-1? | Supported Subset / Format | Deterministic Derivation Policy |
|---|---|:---:|---|---|
| `title` | String | Yes | Verbatim string from `spec.title` | Direct 1:1 mapping |
| `id` | UUIDv5 String | Yes | Canonical 36-char UUID (`^[0-9a-f]{8}-...`) | Deterministically derived via `uuid.uuid5(DNS, f"{ticket_id}:{bundle_id}:{spec_hash}")` |
| `status` | Enum | Yes | `experimental`, `test`, `stable`, `deprecated` | Default: `experimental` (`test` for diagnostic preview) |
| `description` | String | Yes | Verbatim string from `spec.detection_objective` | Direct 1:1 mapping |
| `references` | List[String] | Optional | Sorted list of URLs | MITRE ATT&CK URLs (`https://attack.mitre.org/techniques/...`) + ticket `source_url` |
| `author` | String | Optional | Constant identifier string | Default: `CTI-Detection-Engineering-Pipeline` |
| `date` | String (ISO) | Optional | `YYYY-MM-DD` | Extracted from `spec.generated_at[:10]` if present; omitted otherwise |
| `tags` | List[String] | Yes | Sorted list matching `attack.tXXXX(.XXX)?` | Deterministic lowercase transformation of `spec.attack_techniques` |
| `logsource` | Dictionary | Yes | `category`, `product`, `service` | Mapped from `spec.log_source`; at least one identifying key required |
| `detection` | Dictionary | Yes | Named selection maps + `condition` string | One dictionary per selection/filter; `condition` expression placed last |
| `falsepositives` | List[String] | Optional | Benign false positive scenarios | **Omitted in RULE-1** (no grounded field in schema; options cannot inject ungrounded text) |
| `level` | Enum | Optional | `informational`, `low`, `medium`, `high`, `critical` | Mapped strictly from upstream `context.ticket.severity` if present; **omitted otherwise** |

### Explicitly Unsupported Features (Fail Closed)
- Temporal / aggregation correlations (e.g. `| count() > 5 by User`).
- Vendor-specific field mappings (e.g. Splunk CIM, Elastic ECS, Sentinel ASIM) — deferred to RULE-3.
- Non-standard operators (e.g. `exists` without modifier support, bitwise operations, mathematical comparisons).
- Condition expressions referencing undeclared selections or omitting declared criteria.

---

## 3. DetectionSpecification → Sigma Mapping

The compiler implements the following deterministic field transformation rules:

```mermaid
classDiagram
    class DetectionSpecification {
        +str title
        +str detection_objective
        +List~AttackTechniqueReference~ attack_techniques
        +DetectionLogSource log_source
        +List~DetectionSelection~ selection_conditions
        +List~DetectionFilter~ filters
        +str condition
        +float validated_confidence
        +List~str~ limitations
        +str ticket_id
        +str evidence_bundle_id
        +ValidationStatus validation_status
        +str generated_at
    }
    class SigmaRule {
        +str title
        +str id
        +SigmaStatus status
        +str description
        +List~str~ references
        +str author
        +str date
        +List~str~ tags
        +SigmaLogSource logsource
        +SigmaDetection detection
        +List~str~ falsepositives
        +SigmaLevel level
    }
    DetectionSpecification --> SigmaRule : DeterministicSigmaCompiler.compile()
```

| Source Field (`DetectionSpecification`) | Target Field (`SigmaRule`) | Transformation Logic |
|---|---|---|
| `spec.title` | `rule.title` | Stripped whitespace, verbatim transfer. |
| `spec.ticket_id`, `spec.evidence_bundle_id`, `spec_hash` | `rule.id` | Deterministic UUIDv5 hash over `f"{ticket_id}:{bundle_id}:{spec_hash}"`. |
| *(compiler policy)* | `rule.status` | Set to `SigmaStatus.EXPERIMENTAL` (`"experimental"`). |
| `spec.detection_objective` | `rule.description` | Stripped whitespace, verbatim transfer. |
| `spec.attack_techniques` + `context.ticket.source_url` | `rule.references` | MITRE ATT&CK URLs + source reporting URLs, sorted and deduplicated. |
| *(compiler policy)* | `rule.author` | Fixed policy string: `"CTI-Detection-Engineering-Pipeline"`. |
| `spec.generated_at` | `rule.date` | Date slice `YYYY-MM-DD` from ISO timestamp if present; **omitted** if missing (no fabricated fallback). |
| `spec.attack_techniques` | `rule.tags` | For technique `T1059.001`: `attack.t1059.001` and parent `attack.t1059`. Sorted and lowercase. |
| `spec.log_source` | `rule.logsource` | Dictionary of `category`, `product`, `service` (omitting empty keys). |
| `spec.selection_conditions` + `spec.filters` | `rule.detection.selections` | Selections keyed by `selection_id`/`filter_id` with field and operator modifier. |
| `spec.condition` | `rule.detection.condition` | Validated condition string preserving syntax and referential integrity. |
| `spec.limitations` | *(not mapped to rule)* | Retained exclusively in `SigmaCompilationManifest.limitations`; **omitted from falsepositives**. |
| `context.ticket.severity` | `rule.level` | Mapped strictly if authoritative ticket severity is present (`critical`, `high`, `medium`, `low`, `info`); **omitted otherwise**. |

---

## 4. Field & Operator Mapping Matrix

The compiler implements an explicit allowlist of supported operators. Unsupported operators fail closed immediately with status `UNSUPPORTED`.

| `SelectionOperator` | Value Type | Sigma Modifier | Compiled Sigma YAML Representation | Example |
|---|---|:---:|---|---|
| `EQUALS` | Scalar (`str`, `int`, `float`, `bool`) | *(none)* | `field: value` | `Image: powershell.exe` |
| `CONTAINS` | `str` | `contains` | `field\|contains: value` | `CommandLine\|contains: -enc` |
| `STARTSWITH` | `str` | `startswith` | `field\|startswith: value` | `Image\|startswith: C:\Windows\` |
| `ENDSWITH` | `str` | `endswith` | `field\|endswith: value` | `TargetFilename\|endswith: .ps1` |
| `REGEX` | `str` (valid regex pattern) | `re` | `field\|re: value` | `CommandLine\|re: .*powershell.*` |
| `IN` | `List[Scalar]` | *(none)* | `field: [v1, v2, ...]` | `Image: [powershell.exe, pwsh.exe]` |
| `EXISTS` | `bool` / presence | *(unsupported)* | **FAILS CLOSED** (`UNSUPPORTED_OPERATOR`) | *N/A (vendor-neutral Sigma lacks uniform exists modifier)* |

---

## 5. Condition Syntax & Referential Preservation

The compiler validates the structural syntax and referential integrity of `spec.condition`:

### Supported Grammar
- **Terms:** Declared selection and filter identifiers (e.g. `sel_image`, `sel_cmd`, `flt_admin`), wildcard terms (`sel_*`), or aggregation phrases (`1 of them`, `all of them`, `1 of sel_*`, `all of sel_*`).
- **Connectives:** Standard boolean operators `and`, `or`, `not` (case-insensitive).
- **Grouping:** Parentheses `( ... )`.

### Syntax & Referential Invariants Enforced
1. **Parentheses Balance:** Evaluates open/closed parenthesis count. Mismatches trigger `MALFORMED_CONDITION`.
2. **No Empty Parentheses:** Expressions containing `()` or `( )` fail closed (`MALFORMED_CONDITION`).
3. **No Consecutive Binary Operators:** Constructs such as `and or`, `or and`, `and and`, `or or` fail closed (`MALFORMED_CONDITION`).
4. **No Leading / Trailing Binary Operators:** Expressions starting with `and`/`or` or ending with `and`/`or` fail closed (`MALFORMED_CONDITION`).
5. **No Dangling NOT:** `not` followed by `and`/`or` or appearing at the end of the expression fails closed (`MALFORMED_CONDITION`).
6. **Referential Integrity:** Every non-keyword token in `condition` must match a declared `selection_id` or `filter_id`. Undeclared identifiers trigger `UNKNOWN_CONDITION_IDENTIFIER`.
7. **No Silently Dropped Predicates Invariant:** Every declared selection and filter MUST be referenced in the condition expression. Omitting a declared criterion triggers `DROPPED_PREDICATE`.
8. **Single-Selection Normalization:** If the specification defines exactly one selection condition (e.g. `sel_image`) and `spec.condition == "selection"`, the compiler aligns the condition to `sel_image`.

*Note:* RULE-1 performs bounded condition syntax and referential preservation; full Boolean AST parsing and algebraic equivalence checking is deferred to RULE-2.

---

## 6. Grounding & Provenance Preservation

Supervisor feedback emphasizes that **generated rules must be explainable and verifiable, not merely syntactically valid YAML**. 

RULE-1 establishes machine-readable provenance preservation through [`SigmaCompilationManifest`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_models.py):

```json
{
  "rule_id": "7483f79b-58bf-55aa-9326-b278000d43d9",
  "ticket_id": "TICKET-LLM-001",
  "evidence_bundle_id": "BUNDLE-LLM-001",
  "spec_hash": "34c79d50bfd176a3e300ed1895169256f2a1832daaad7da6a9680d01cf31b300",
  "predicate_mappings": [
    {
      "sigma_selection_id": "sel_image",
      "field": "Image",
      "modifier": "endswith",
      "value": "powershell.exe",
      "specification_path": "selection_conditions[0]",
      "evidence_ids": ["ev_ps_001"],
      "rationale": "Matches PowerShell interpreter process."
    },
    {
      "sigma_selection_id": "sel_cmd",
      "field": "CommandLine",
      "modifier": "contains",
      "value": "-enc",
      "specification_path": "selection_conditions[1]",
      "evidence_ids": ["ev_ps_001"],
      "rationale": "Matches base64 encoded execution flag."
    }
  ],
  "attack_tag_mappings": {
    "T1059.001": "attack.t1059.001"
  },
  "logsource_mapping": {
    "category": "process_creation",
    "product": "windows",
    "service": "sysmon"
  },
  "limitations": [
    "Attackers may invoke unencoded commands or alternate hosts."
  ],
  "diagnostic_preview": false,
  "compiled_at": "2026-10-15T08:00:00Z"
}
```

### Thesis Grounding Invariants Enforced
- **Zero Hallucinated Values:** Every value in the compiled rule's detection block must match a value declared in the source `DetectionSpecification`. The validator explicitly scans for invented values.
- **Evidence Citation Requirement:** Any selection condition or filter that has an empty `evidence_ids` list fails closed with status `UNGROUNDED` (`UNGROUNDED_PREDICATE`).
- **Cryptographic Binding:** The manifest records both `spec_hash` and `rule_id` (derived via UUIDv5 from the specification identity), binding the rule immutably to its supporting evidence bundle and ticket.
- **Limitations Preserved in Manifest:** Generic detection blind spots are safely preserved in `manifest.limitations` without contaminating Sigma `falsepositives`.

---

## 7. Input Validation Status & Lifecycle Policy

The compiler aligns strictly with the frozen LLM-1 validation lifecycle:

```mermaid
flowchart TD
    In["DetectionSpecification Input"] --> StatusCheck{"spec.validation_status"}
    
    StatusCheck -->|VERIFIED| AuthPath["Authoritative Compilation\n(status: experimental, diagnostic_preview=false)"]
    AuthPath --> CompSuccess["Emits SigmaRule & Manifest\n(status: COMPILED)"]
    
    StatusCheck -->|NEEDS_REVISION| CheckDiag{"options['diagnostic_preview']"}
    CheckDiag -->|False (default)| FailClosedNR["Fail Closed: INVALID_SPECIFICATION\n('Only VERIFIED specifications are accepted...')"]
    CheckDiag -->|True| DiagPreview["Non-Authoritative Diagnostic Preview\n(status: test, manifest.diagnostic_preview=true)"]
    DiagPreview --> CompSuccess
    
    StatusCheck -->|DRAFT| FailClosedDraft["Fail Closed: INVALID_SPECIFICATION\n('Unvalidated draft specifications cannot be compiled')"]
    StatusCheck -->|REJECTED| FailClosedRej["Fail Closed: INVALID_SPECIFICATION\n('Rejected specifications cannot be compiled')"]
```

1. **`VERIFIED` (Authoritative Path):**  
   The specification has passed all deterministic grounding and schema checks. The compiler emits an authoritative `SigmaRule` with `status: experimental` (or user status) and `SigmaCompilationStatus.COMPILED`.
2. **`NEEDS_REVISION` (Diagnostic Preview Path):**  
   The specification has grounding or citation discrepancies that require revision.  
   - By default: Fails closed with `INVALID_SPECIFICATION` (`"Cannot compile unverified specification with validation_status='NEEDS_REVISION'. Only VERIFIED specifications are accepted for authoritative rule generation."`).  
   - Diagnostic Preview Mode (`options={"diagnostic_preview": True}`): Compiles with `status: test`, logs a `DIAGNOSTIC_PREVIEW_NOTICE`, and sets `manifest.diagnostic_preview = True`. This rule is explicitly non-authoritative.
3. **`DRAFT` (Fail-Closed):**  
   Raw, unvalidated draft specifications fail closed with `INVALID_SPECIFICATION`.
4. **`REJECTED` (Fail-Closed):**  
   Specifications rejected for anti-leakage or identity violations fail closed with `INVALID_SPECIFICATION`.

---

## 8. Internal Structural Validation Engine

Implemented in [`backend/rule_generation/sigma_validator.py`](file:///C:/CT502H/thesis-cti/backend/rule_generation/sigma_validator.py):

> **Validation Scope Clarification:**  
> The RULE-1 validator performs **internal structural validation for the supported RULE-1 Sigma subset**.  
> It does not invoke an external SigmaHQ community parser or complete schema suite; formal external schema validation and linter integration is deferred to RULE-2.

### Internal Validation Checks
1. **YAML Round-Trip Validation:** `dump` $\rightarrow$ `safe_load` $\rightarrow$ `dump` $\rightarrow$ `safe_load` must yield an identical dictionary.
2. **Schema Structural Validation:** Verifies required top-level fields, UUID format, valid status and level enums, non-empty logsource with identifying keys, non-empty selections, supported modifiers, and condition syntax rules.
3. **Semantic Invariants Validation:** Checks predicate count match, absence of invented values, evidence grounding coverage, absence of limitations in falsepositives, and ticket/bundle identity consistency.

---

## 9. Representative End-to-End Example

### Step 1: Upstream Context & Security Ticket
- **Ticket ID:** `TICKET-LLM-001`
- **Severity:** `high` (authoritative ticket severity)
- **Extracted Observables:** `Image: powershell.exe`, `CommandLine: -enc`, `ATT&CK: T1059.001`
- **Supporting Evidence:** `ev_ps_001`

### Step 2: Grounded DetectionSpecification
```json
{
  "ticket_id": "TICKET-LLM-001",
  "evidence_bundle_id": "BUNDLE-LLM-001",
  "title": "Suspicious Encoded PowerShell Execution",
  "detection_objective": "Detects execution of Windows PowerShell with base64 encoded command arguments.",
  "attack_techniques": [
    {
      "attack_id": "T1059.001",
      "technique_name": "PowerShell",
      "subtechnique": true,
      "parent_technique_id": "T1059",
      "evidence_ids": ["ev_ps_001"]
    }
  ],
  "log_source": {
    "category": "process_creation",
    "product": "windows",
    "service": "sysmon",
    "source_evidence_ids": ["ev_ps_001"]
  },
  "required_fields": ["Image", "CommandLine"],
  "selection_conditions": [
    {
      "selection_id": "sel_image",
      "field": "Image",
      "operator": "endswith",
      "value": "powershell.exe",
      "evidence_ids": ["ev_ps_001"]
    },
    {
      "selection_id": "sel_cmd",
      "field": "CommandLine",
      "operator": "contains",
      "value": "-enc",
      "evidence_ids": ["ev_ps_001"]
    }
  ],
  "condition": "sel_image and sel_cmd",
  "validated_confidence": 0.95,
  "limitations": ["Attackers may invoke unencoded commands or alternate hosts."],
  "validation_status": "VERIFIED",
  "generated_at": "2026-10-15T08:00:00Z"
}
```

### Step 3: Resulting Compiled Sigma Rule (`sigma_rule.yml`)
```yaml
title: Suspicious Encoded PowerShell Execution
id: 7483f79b-58bf-55aa-9326-b278000d43d9
status: experimental
description: Detects execution of Windows PowerShell with base64 encoded command arguments.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: CTI-Detection-Engineering-Pipeline
date: '2026-10-15'
tags:
  - attack.t1059
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
  service: sysmon
detection:
  sel_cmd:
    CommandLine|contains: -enc
  sel_image:
    Image|endswith: powershell.exe
  condition: sel_image and sel_cmd
level: high
```

*Notes on output:*
- `level: high` is derived strictly from `ticket.severity = "high"`, **not** from `validated_confidence = 0.95`. If ticket severity were absent, `level` would be omitted.
- `falsepositives` is omitted because the specification contains no authoritative benign false positive list. The detection limitation is preserved in `compilation_manifest.json`.

---

## 10. Supervisor Q&A Guide

### Q1: Why use two-stage generation instead of asking the LLM for Sigma directly?
**Answer:** Prompting an LLM to generate raw Sigma YAML directly conflates threat reasoning with syntax serialization. Under direct prompting, LLMs frequently hallucinate telemetry field names, invent ungrounded indicators, create invalid boolean conditions, or produce unparseable YAML. By decoupling into Stage 1 (`DetectionSpecification` schema validation) and Stage 2 (deterministic syntax compilation), the LLM is restricted to behavioral threat reasoning over bounded evidence, while syntax correctness, determinism, and provenance are mathematically guaranteed by the compiler.

### Q2: What schema does DetectionSpecification use?
**Answer:** `DetectionSpecification` is a strongly typed Pydantic model (`backend/detection_spec/detection_spec_models.py`) with `extra="forbid"`. It contains explicit fields for `title`, `detection_objective`, `attack_techniques`, `log_source`, `required_fields`, `selection_conditions`, `filters`, boolean `condition`, `evidence_ids`, `validated_confidence`, and system identity bindings (`ticket_id`, `evidence_bundle_id`).

### Q3: How is each DetectionSpecification field mapped to Sigma?
**Answer:** Mappings are 1:1 and deterministic:
- `title` $\rightarrow$ `title`
- `ticket_id` + `evidence_bundle_id` + `spec_hash` $\rightarrow$ `id` (UUIDv5)
- `detection_objective` $\rightarrow$ `description`
- `attack_techniques` $\rightarrow$ `tags` (`attack.tXXXX(.XXX)?`) + `references`
- `log_source` $\rightarrow$ `logsource` (`category`, `product`, `service`)
- `selection_conditions` / `filters` $\rightarrow$ `detection` selections
- `condition` $\rightarrow$ `detection.condition`
- `ticket.severity` $\rightarrow$ `level` (if present; omitted otherwise)
- `generated_at` $\rightarrow$ `date` (if present; omitted otherwise)

### Q4: Which Sigma subset is supported?
**Answer:** The compiler supports vendor-neutral event rules with metadata (`title`, `id`, `status`, `description`, `references`, `author`, `date`, `tags`), log sources (`category`, `product`, `service`), and detection selections with boolean conditions (`and`, `or`, `not`, parentheses). Temporal aggregations and vendor-specific dialect conversions are intentionally excluded at RULE-1.

### Q5: What operators are supported?
**Answer:** Six core operators are supported:
- `equals` $\rightarrow$ scalar match (`field: val`)
- `contains` $\rightarrow$ string substring (`field|contains: val`)
- `startswith` $\rightarrow$ string prefix (`field|startswith: val`)
- `endswith` $\rightarrow$ string suffix (`field|endswith: val`)
- `regex` $\rightarrow$ regular expression pattern (`field|re: pattern`)
- `in` $\rightarrow$ set membership / OR list (`field: [val1, val2]`)

### Q6: What happens when a mapping is unsupported?
**Answer:** The compiler fails closed. It returns status `UNSUPPORTED` with a structured `SigmaCompilationIssue` detailing the unsupported operator or predicate, preventing any partial or guessed rule from being emitted.

### Q7: How do we prevent the compiler from hallucinating a new IOC or value?
**Answer:** The compiler is a deterministic Python algorithm with zero generative components. In addition, `SigmaRuleValidator.validate_semantic_invariants()` audits every value in the compiled rule's detection block against the values declared in `spec.selection_conditions` and `spec.filters`. If any value in the rule does not exist in the source specification, validation fails immediately.

### Q8: How is ATT&CK represented in Sigma?
**Answer:** ATT&CK techniques are mapped to standardized Sigma tags following the official taxonomy: lowercase string prefixed by `attack.`, such as `attack.t1059` and `attack.t1059.001`. If a sub-technique is present, both the sub-technique tag and its parent technique tag are included.

### Q9: How is provenance retained?
**Answer:** Provenance is preserved through `SigmaCompilationManifest`, which is generated alongside the rule. The manifest maps each compiled Sigma selection criterion to its exact Pydantic path in the specification, the field name, modifier, value, rationale, and cited upstream evidence IDs (`evidence_ids`).

### Q10: How do we prove compilation is deterministic?
**Answer:** Compilation determinism is proven unit-testically in `tests/test_rule_generation.py::test_compile_is_deterministic`. For any given specification, two independent invocations produce identical YAML strings, identical SHA-256 rule hashes, identical UUIDv5 identifiers, and identical manifest dumps.

### Q11: What exactly has RULE-1 validated?
**Answer:** RULE-1 validates:
1. Serialization validity (YAML round-trip preservation).
2. Internal Sigma structural validity for the supported subset.
3. Compiler semantic invariants (predicate count preservation, absence of invented values, evidence grounding coverage, separation of limitations from falsepositives).

### Q12: What has NOT yet been validated?
**Answer:** RULE-1 does **NOT** validate:
- Formal external SigmaHQ schema compliance (deferred to RULE-2).
- SIEM query translation (Splunk SPL, Elastic ES|QL, Sentinel KQL — deferred to RULE-3).
- Telemetry effectiveness (True Positives, False Positives, False Negatives, Precision, Recall, FPR — deferred to RULE-4).

---

## 11. Open Evaluation-Design Item: Telemetry Thresholds

Supervisor feedback asks:
> *"What Precision, Recall, and false-alert threshold makes a rule VERIFIED, and what is the basis?"*

**Formal Thesis Position for RULE-1:**  
RULE-1 explicitly **does not invent or declare arbitrary telemetry thresholds** (such as $\text{Precision} \ge 0.80$ or $\text{Recall} \ge 0.80$) prior to empirical evaluation. Establishing such thresholds without an empirical telemetry baseline would be scientifically ungrounded.

Determining the operational threshold policy is recorded as an **open evaluation-design item** to be resolved in Phase RULE-4 based on empirical replay against the CTI-REALM telemetry test corpus (`aksaudit.jsonl` and associated benign activity streams).

---

## 12. Future RULE Stages (Planned Roadmap)

- **RULE-1 (Current):** Deterministic compilation of `DetectionSpecification` into vendor-neutral Sigma rules with provenance manifests and internal structural validation.
- **RULE-2 (Next):** Formal external SigmaHQ schema validation, linter integration, and full AST expression verification.
- **RULE-3:** Integration with `pySigma` conversion backends to compile Sigma rules into target SIEM languages (Splunk SPL, Elasticsearch ES|QL, Microsoft Sentinel KQL) and execute against telemetry streams.
- **RULE-4:** Comprehensive experimental evaluation measuring True Positives, False Positives, False Negatives, Precision, Recall, FPR, and Grounded-Rule Rate across baselines and ablations.
