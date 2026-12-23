# APP-1 — Application Architecture Design

## 1. Objective

This document formalizes the architectural decisions governing the application layer designed for the Cyber Threat Intelligence (CTI) detection engineering thesis project.

The research core of this project establishes a research pipeline experimentally evaluated under the controlled RULE-5 protocol for transforming unstructured threat intelligence into standardized, conforming, and empirically evaluated detection rules. However, scientific code alone is difficult for practitioners, evaluators, and thesis examiners to inspect, reproduce, and interact with without executing terminal scripts.

The goal of the application layer is **not** to rewrite, replace, or optimize the underlying research algorithms. Rather, it introduces an **Application Demonstrator** that orchestrates the frozen research components into a structured, transparent, and auditable web demonstrator.

### Research Core vs. Application Demonstrator

| Dimension | Research Core (RULE-1 – RULE-5) | Application Demonstrator (APP-1 – APP-5) |
|:---|:---|:---|
| **Primary Purpose** | Scientific discovery, formal grounding, graph expansion, deterministic compilation, empirical evaluation. | Lifecycle management, relational persistence, workflow orchestration, audit logging, interactive presentation. |
| **Execution Context** | Standalone Python modules, batch evaluation scripts, frozen fixture suites. | Multi-tier web demonstrator (FastAPI backend + Vue 3 frontend + SQLite persistence). |
| **Data Mutability** | Read-only input datasets; file-backed outputs in `outputs/`. | Append-only relational audit logs; historical artifact projection; runtime state tracking. |
| **Evaluation Scope** | Controlled scientific benchmarks, confusion matrices, leakage audits. | Presentation of experimental metrics alongside clear scientific scope boundaries. |
| **Modification Policy** | **Strictly frozen** (`f38dd00`). Semantics must never be modified to suit UI convenience. | Wraps and invokes research modules via clean application service adapters. |

---

## 2. Starting Research Baseline

The application architecture directly builds upon the frozen research checkpoints:

- **Research Baseline Commit**: `f38dd00` (`feat(rule-5): freeze experimental rule evaluation baseline`)
- **Regression Suite**: 586 research unit and integration tests passing.
- **Frozen Modules**:
  1. `backend/tickets/` — Security Ticket Ingestion (ST-1) and Enrichment (ST-2).
  2. `backend/rule_generation/` — Deterministic Grounded Sigma Generation (**RULE-1**).
  3. `backend/rule_validation/` — External Conformance Validation via pySigma and JSON Schema (**RULE-2**).
  4. `backend/rule_backend/` — Target Query Translation and Field Compatibility (**RULE-3**).
  5. `backend/rule_execution/` — Telemetry Replay Engine and Execution Feasibility (**RULE-4**).
  6. `backend/rule_evaluation/` — Experimental Evaluation, Controlled Ground Truth, and Leakage Auditing (**RULE-5**).

**Core Constraint**: The application layer must **never mutate frozen research semantics**. If an application requirement exposes a gap in research capability, the application must handle it honestly (e.g., fail closed, mark unpersisted stages as `NOT_AVAILABLE`, or require explicit adapters) rather than altering frozen scientific logic.

---

## 3. Architecture Boundary

The architecture follows a strict layered dependency hierarchy:

```
[ Frontend: Vue 3 Single-Page Application ]
                      │ HTTP / JSON
                      ▼
[ Presentation: FastAPI REST API (/api/v1) ]
                      │ Pydantic DTOs
                      ▼
[ Orchestration: Application Services Layer ]
         │                               │
         ▼                               ▼
[ Persistence Layer: SQLite / SQLAlchemy ]   [ Frozen Research Core Modules ]
(Repositories, Relational Audit Trails)     (ST-1, ST-2, RULE-1, 2, 3, 4, 5)
```

### Application Layer Responsibilities
- **Workflow Orchestration**: Directing inputs sequentially through ingestion, enrichment, retrieval, graph expansion, fusion, context building, LLM drafting, validation, and compilation.
- **Relational Persistence**: Recording structured lifecycle runs, execution steps, evidence snapshots, detection specifications, rules, validations, translations, replays, and evaluations in SQLite.
- **Provenance Tracking**: Preserving cryptographic file hashes (SHA-256), relative artifact paths, git commit checkpoints, and authoritative case linkages.
- **Scientific Audit Logging**: Recording execution durations, status levels, skipped stages, and sanitized error messages.
- **Analyst-Facing Presentation**: Exposing clean HTTP REST endpoints and interactive UI components without leaking internal exceptions or filesystem structures.

### Forbidden Application Layer Behaviors
The application layer must **NOT**:
1. Reimplement or bypass retrieval algorithms.
2. Synthesize fake Knowledge Graph nodes, edges, or paths.
3. Fabricate synthetic evidence bundles or artificial fusion confidence scores.
4. Invent heuristic detection logic or mappings (e.g., hardcoding `ipv4 -> DestinationIp` outside authoritative research grounding).
5. Bypass deterministic validation hard gates (e.g., creating an active rule if spec verification or Sigma conformance fails).
6. Fabricate benchmark labels or confusion matrices for uncharacterized custom rules.

---

## 4. Workflow Separation

A key design requirement of APP-1 is the **strict separation of three distinct lifecycles**. Rule generation, telemetry replay, and scientific evaluation have different input requirements, execution characteristics, and trust boundaries. They must never be conflated into a single monolithic workflow.

```mermaid
flowchart TD
    subgraph WF1["1. Generation Workflow"]
        T["Security Ticket"] --> ST1["ST-1: Ingestion"]
        ST1 --> ST2["ST-2: Enrichment"]
        ST2 --> RET["Retrieval"]
        RET --> KG{"KG Service<br/>Present?"}
        KG -- Yes --> EXP["KG Expansion"]
        KG -- No --> FLAT["Flat Mode"]
        EXP --> FUS["Evidence Fusion"]
        FLAT --> FUS
        FUS --> CTX["Detection Context"]
        CTX --> LLM["LLM Proposal"]
        LLM --> VAL{"DetectionSpecValidator<br/>Status == VERIFIED?"}
        VAL -- No --> FAIL1["FAIL CLOSED<br/>DETECTION_SPEC_NOT_VERIFIED"]
        VAL -- Yes --> COMP["Deterministic Compiler"]
        COMP --> EXT{"ExternalSigmaValidator<br/>Status == PASS?"}
        EXT -- No --> FAIL2["FAIL CLOSED<br/>SIGMA_CONFORMANCE_FAILED"]
        EXT -- Yes --> READY["RULE_READY<br/>(Sigma Rule Active)"]
        READY -.-> OPT["Optional RULE-3 Splunk Translation"]
    end

    subgraph WF2["2. Replay Workflow"]
        SR1["Active Sigma Rule"] --> TRANS["Telemetry Translation"]
        TRANS --> REPLAY["Replay Engine"]
        REPLAY --> ALERTS["Raw Alert Matches<br/>(Classification: UNKNOWN)"]
    end

    subgraph WF3["3. Evaluation Workflow"]
        SR2["Active Sigma Rule"] --> AUTH{"Authoritative Benchmark<br/>Candidate?"}
        AUTH -- No --> GTU["GROUND_TRUTH_UNAVAILABLE<br/>(Metrics: Null / Leakage: UNRESOLVED)"]
        AUTH -- Yes --> GTB["Ground Truth Builder"]
        GTB --> EVAL["Rule Evaluator"]
        EVAL --> METRICS["Controlled Metrics<br/>(TP, FP, TN, FN, F1)"]
    end
```

### 4.1 Generation Workflow
The generation workflow accepts a threat report or security ticket and produces a validated Sigma rule.

```
Security Ticket
  → ST-1 Ingestion (Normalization)
  → ST-2 Enrichment (IOC extraction & MITRE grounding)
  → Retrieval (Exact / Hybrid search over unified evidence)
  → Knowledge Graph (Optional contextual expansion)
  → Evidence Fusion (Synthesizing flat and relational evidence into EvidenceBundle)
  → Grounding (Mapping evidence observables to log source fields)
  → Detection Context (Context assembly)
  → LLM Draft (Untrusted specification proposal)
  → DetectionSpecValidator (Hard Gate 1)
  → Authoritative DetectionSpecification Record
  → Deterministic Sigma Compilation
  → External Sigma Conformance Validation (Hard Gate 2)
  → RULE_READY (Active Sigma Rule Record)
```

**Rule Readiness Invariant**: `RULE_READY` is reached **only** after both deterministic validation gates pass:
1. `DetectionSpecValidator.validate()` returns `ValidationStatus.VERIFIED`.
2. `ExternalSigmaValidator.validate_yaml()` returns `overall_status == PASS` (pysigma and schema conformance verified).

Backend translation (RULE-3) is a downstream optional verification step; it does not block or define `RULE_READY`.

### 4.2 Replay Workflow
The replay workflow evaluates an existing, compiled Sigma rule against recorded telemetry events:
- Translates the rule's predicates and condition into an `ExecutableRule`.
- Resolves normalized telemetry streams (e.g., `deviceprocessevents.jsonl`, `devicenetworkevents.jsonl`).
- Feeds events through the `ReplayEngine`.
- Outputs execution metrics (`records_executable`, `matched_event_count`, `execution_error_count`) and raw alert records.

**Scientific Labeling Invariant**: In an empirical or unlabeled telemetry environment, raw alert matches represent **raw triggering events**, not confirmed True Positives. The replay workflow strictly classifies every raw alert match as **`UNKNOWN`**. It never labels matches as TP or FP without independent ground-truth annotations.

### 4.3 Evaluation Workflow
The evaluation workflow assesses a rule's scientific performance against an independent, labeled benchmark dataset:
- Evaluates the rule against ground-truth benchmark events containing known positive and negative procedure executions.
- Audits data leakage across upstream extraction and generation contexts.
- Computes standard confusion matrices ($TP, FP, TN, FN$) and classification metrics (Precision, Recall, Macro-F1, False Positive Rate).

**Fail-Closed Evaluation Invariant**: If a rule cannot be cryptographically and factually verified as belonging to the controlled benchmark suite, the workflow emits **`GROUND_TRUTH_UNAVAILABLE`**. All confusion matrix counts and metrics remain strictly `null` (never substituted with zero or fabricated values).

---

## 5. Runtime Modes

The application supports two distinct execution paradigms:

### 1. `FROZEN_DEMO`
- **Purpose**: Fast, fully deterministic, zero-cost demonstration and evaluation of the thesis's three authoritative representative cases.
- **Behavior**: Directly reads, verifies, and projects the authoritative historical research artifacts persisted in `outputs/`.
- **Requirements**: Does not call live LLM APIs; does not execute live retrieval; requires zero external network dependencies.
- **Audit Characteristics**: Stage execution mode is marked as `IMPORTED_FROZEN` (or `NOT_AVAILABLE` where historical intermediate stages were not saved standalone); stage durations are recorded as `null` to avoid inventing artificial runtimes.

### 2. `LIVE_GENERATION`
- **Purpose**: End-to-end execution of the generation pipeline on novel analyst tickets.
- **Behavior**: Executes genuine ST-1 normalization, ST-2 enrichment, runtime retrieval, evidence fusion, grounding, LLM drafting, deterministic validation, and compilation.
- **Architectural Sub-Modes**:
  - `KG_ASSISTED`: An actual `GraphExpansionService` is injected. Discovered relational evidence IDs, paths, and graph candidates are forwarded into evidence fusion and recorded in the evidence snapshot.
  - `FLAT_RETRIEVAL_NO_KG`: No graph expansion service is available. The pipeline falls back cleanly and honestly to flat evidence retrieval. The `KG_COMPLETED` stage is marked as `NOT_AVAILABLE` with duration `null`, rather than falsely claiming executed success.

---

## 6. Frozen Demo Philosophy

The repository's historical research artifacts represent frozen research artifacts generated during earlier controlled thesis evaluation runs. The demonstrator must preserve the scientific integrity of these artifacts:

1. **Projection, Not Regeneration**: Frozen demo mode loads and projects existing artifacts from disk (`outputs/rule_generation/`, `outputs/rule_validation/`, `outputs/rule_backend/`, `outputs/rule_execution/`, `outputs/rule_evaluation/`). It does not rerun the LLM or mutate rule YAML.
2. **Honesty Regarding Historical Intermediates**: Intermediate retrieval, KG, and fusion artifacts were not persisted as standalone JSON files in the original research runs of Cases 01–03. In `FROZEN_DEMO`, the corresponding generation steps are honestly recorded with `status = NOT_AVAILABLE`, `execution_mode = NOT_AVAILABLE`, and `duration_ms = null`. The system never fabricates historical timestamps or synthetic intermediate bundles.
3. **Idempotent Projection**: Multiple calls to open a frozen case must never duplicate database records, increment rule version numbers, or overwrite existing entities.

---

## 7. Persistence Design

The persistence tier utilizes SQLite via SQLAlchemy 2.0 ORM with a synchronous connection model.

### Relational Schema (10 Entities)
1. `security_tickets` — Raw input text, ticket metadata, normalized observables, and quality gate results.
2. `generation_runs` — Execution run metadata, mode, current stage, research checkpoint, architecture mode, error logs.
3. `generation_steps` — Granular stage-by-stage audit trail (12 stages), status, duration, artifact pointers, and SHA-256 digests.
4. `evidence_snapshots` — File pointers, bundle identifiers, and summary statistics linking runs to research evidence.
5. `detection_specifications` — Authoritative validated intermediate detection specifications.
6. `sigma_rules` — Append-only compiled Sigma rules with logical rule identifiers, versions, YAML content, and manifests.
7. `validation_runs` — pySigma syntax and JSON schema validation conformance records.
8. `translation_runs` — Splunk/Sysmon query translations, conversion statuses, and field compatibility results.
9. `replay_runs` — Telemetry replay outcomes, event counts, error counts, and raw alert lists.
10. `evaluation_runs` — Ground-truth benchmark evaluations, confusion matrices, F1 scores, and leakage audit statuses.

### Corpus and Graph Isolation
The multi-gigabyte raw CTI corpus (threat reports, DigitalSide IOCs) and the entire Knowledge Graph database (thousands of nodes and edges) are **intentionally not duplicated into SQLite**. 

SQLite stores **metadata, audit logs, and provenance pointers**. Deep research data remains in file-backed research directories and dedicated graph indexes, linked via relative file paths and SHA-256 hashes.

---

## 8. Provenance Model

Every persistent application artifact must maintain verifiable scientific provenance:
- **Research Checkpoint**: Git commit SHA (e.g., `f38dd00` or `2ff3ad7`) identifying the exact code baseline.
- **Source Artifact Path**: Normalized, relative POSIX path from the repository root (e.g., `outputs/rule_generation/examples/case_01_powershell_encoded/sigma_rule.yml`). Absolute filesystem paths are strictly prohibited in public models.
- **Cryptographic Hash**: SHA-256 digest computed over raw artifact bytes, ensuring tamper-evident persistence.
- **Authoritative Case Identifier**: Explicit linkage to verified benchmark cases (`case_01_powershell_encoded`, `case_02_scheduled_task`, `case_03_c2_network_connection`).
- **Execution Mode**: Transparently distinguishing `EXECUTED`, `IMPORTED_FROZEN`, `NOT_AVAILABLE`, and `SKIPPED`.

---

## 9. Rule Versioning

To ensure scientific repeatability and defensibility, Sigma rules are strictly **append-only and immutable**:

- **Logical Identifier (`logical_rule_id`)**: A persistent business identifier grouping rule revisions (e.g., `LR-WIN-PS-001`).
- **Version Number (`version`)**: An integer starting at `1` and monotonically incrementing upon subsequent generation runs for the same logical rule ID.
- **Unique Constraint**: The database enforces `UniqueConstraint("logical_rule_id", "version")`.
- **No In-Place Overwrites**: An existing rule record is never updated or overwritten in place. Any update or refinement creates a distinct new version record (`version = N + 1`).

---

## 10. Scientific Trust Boundary

The architecture enforces an unambiguous trust boundary separating unverified probabilistic AI outputs from authoritative security rules:

```
┌────────────────────────────────────────────────────────┐
│ UNTRUSTED ZONE                                         │
│ LLMDetectionSpecificationDraft                         │
│ - Probabilistic output from Large Language Model      │
│ - May contain hallucinations, invalid syntax, or      │
│   unsupported field names                              │
└───────────────────────────┬────────────────────────────┘
                            │
                            ▼
              [ DetectionSpecValidator ]
              - Deterministic verification
              - MITRE technique grounding check
              - Field existence & log source schema check
              - Confidence score verification
                            │
                            ▼
┌────────────────────────────────────────────────────────┐
│ AUTHORITATIVE ZONE                                     │
│ DetectionSpecification (Persisted Record)              │
│ - Authoritative, verified intermediate representation  │
└───────────────────────────┬────────────────────────────┘
                            │
                            ▼
              [ DeterministicSigmaCompiler ]
              - Rule-based AST translation
                            │
                            ▼
              [ ExternalSigmaValidator ]
              - Independent pySigma parse gate
              - Official Sigma JSON Schema gate
                            │
                            ▼
┌────────────────────────────────────────────────────────┐
│ VERIFIED ARTIFACT                                      │
│ SigmaRuleRecord (Status: ACTIVE, Current: RULE_READY) │
└────────────────────────────────────────────────────────┘
```

1. **`LLMDetectionSpecificationDraft`** is treated as an **untrusted proposal**. It is never directly compiled into Sigma and is never granted an authoritative database identity.
2. Only after passing `DetectionSpecValidator` does it become an authoritative **`DetectionSpecification`** record.
3. Only after passing `DeterministicSigmaCompiler` and `ExternalSigmaValidator` does the resulting rule achieve **`ACTIVE`** status and transition to **`RULE_READY`**.

---

## 11. Application Error Philosophy

The application layer strictly enforces a **fail-closed** error handling policy:

| Error Code | Trigger Condition | System Behavior |
|:---|:---|:---|
| `APPLICATION_INTEGRATION_BLOCKER` | Required runtime component (e.g., live retriever or grounding adapter) is not injected. | Aborts generation run; marks current stage as `FAILED`; marks downstream stages as `SKIPPED`; commits failed run. |
| `LLM_GENERATION_DISABLED` | LLM drafting reached but `OPENAI_LIVE_ENABLED=false` and no mock provider supplied. | Fails closed at stage 8 (`DRAFT_GENERATED`); does not fabricate mock draft. |
| `DETECTION_SPEC_NOT_VERIFIED` | Draft fails `DetectionSpecValidator` (e.g., ungrounded observables, low confidence). | Fails closed at stage 9 (`SPEC_VERIFIED`); no Sigma compilation attempted; no active rule created. |
| `SIGMA_CONFORMANCE_FAILED` | Compiled YAML fails pySigma or schema validation. | Fails closed at stage 11 (`RULE_VALIDATED`); marks rule record as `INVALID`; skips `RULE_READY`. |
| `GROUND_TRUTH_UNAVAILABLE` | Evaluation attempted on custom rule without independent labeled benchmark control. | Returns status `GROUND_TRUTH_UNAVAILABLE`; leaves TP/FP/TN/FN and metrics as `null`; marks leakage as `UNRESOLVED`. |

**Error Sanitization**: Persistent runs maintain a distinction between `safe_error_message` (clean, path-stripped, user-facing summary) and `internal_debug_trace` (full stack traces and internal exceptions). Public APIs expose only the safe error message.

---

## 12. Non-Goals

To maintain research focus and project feasibility, APP-1 explicitly excludes:
- **Authentication & Authorization**: No multi-tenant RBAC, OAuth2, or analyst session management. Designed for single-tenant local evaluation.
- **Cloud Infrastructure & Containerization**: No Kubernetes, Docker Compose, or cloud-native telemetry pipelines.
- **Production SIEM Ingestion**: No live streaming connectors for Splunk Cloud, Microsoft Sentinel, or Elastic SIEM.
- **General-Purpose Graph Explorer**: No arbitrary Neo4j graph browsing or free-form graph editing.
- **Manual Rule Editing**: The demonstrator demonstrates automated detection engineering from intelligence; manual Sigma YAML editing is out of scope.
- **Enterprise Effectiveness Claims**: The demonstrator does not claim readiness for production security operations center (SOC) deployment.

---

## 13. Planned Application Phases

```
APP-1 ────────► APP-2 ────────► APP-3 ────────► APP-4 ────────► APP-5
Architecture    Persistence     FastAPI         Vue 3           End-to-End
Design Complete Frozen @ 2ff3ad7 Contract Draft  Not Started     Not Started
```

- **APP-1 (Architecture Design)**: Status: **DESIGN COMPLETE**. Defined workflow isolation, trust boundaries, error semantics.
- **APP-2 (Persistence & Orchestration)**: Status: **IMPLEMENTED & FROZEN @ 2ff3ad7**. Relational persistence, SQLAlchemy models, repositories, DTOs, seed projection, orchestration services.
- **APP-3 (FastAPI REST API)**: Status: **CONTRACT DRAFT / PENDING REVIEW** *(Implementation NOT STARTED)*. Endpoint routing, Pydantic schemas, dependency injection.
- **APP-4 (Vue 3 Demonstrator Frontend)**: Status: **NOT STARTED**. Single-page demonstrator application, Pinia store, workflow stepper UI.
- **APP-5 (Integration & Demo Hardening)**: Status: **NOT STARTED**. Integration validation, end-to-end demo hardening, presentation preparation.

---

## 14. APP-1 Decision Summary

1. **Three Isolated Lifecycles**: Generation, Replay, and Evaluation are independent services.
2. **Strict Verification Gates**: Spec verification and Sigma conformance are mandatory fail-closed gates before `RULE_READY`.
3. **Separation of Translation from Readiness**: Vendor translation (RULE-3) is optional downstream verification, not a prerequisite for `RULE_READY`.
4. **Honest Projection**: `FROZEN_DEMO` projects disk artifacts as authoritative history, with zero LLM cost and honest `NOT_AVAILABLE` labeling for unpersisted intermediate stages.
5. **Audit Invariants**: Raw telemetry matches remain `UNKNOWN` without benchmark labels; custom rules without ground truth yield `null` metrics.
6. **Append-Only Immutability**: Rules are versioned monotonically and never updated in place.

