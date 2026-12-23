# Phase RULE-3: Backend Translation and Telemetry Schema Compatibility

**Phase Status:** **IMPLEMENTED & VERIFIED**  
**Preceding Checkpoints:**  
- [`336d54e`](file:///C:/CT502H/thesis-cti) (Frozen LLM-1.2B Grounded Detection Specification Baseline)  
- [`dc66755`](file:///C:/CT502H/thesis-cti) (Frozen RULE-1 Deterministic Grounded Sigma Generation Baseline)  
- [`f617725`](file:///C:/CT502H/thesis-cti) (Frozen RULE-2 External Sigma Conformance Validation Baseline)  
**Implementation Modules:** [`backend/rule_backend/`](file:///C:/CT502H/thesis-cti/backend/rule_backend/)  
**Test Suite:** [`tests/test_rule_backend.py`](file:///C:/CT502H/thesis-cti/tests/test_rule_backend.py) (24 passed)  
**Full Regression:** 492 passed across repository (100% green)  
**Final Verdict:** `PASS WITH TELEMETRY LIMITATION` (Dynamically derived from measured outcomes)

---

## 1. Primary Research Questions

Phase RULE-3 addresses two distinct empirical research questions that form the bridge between vendor-neutral Sigma detection rules and target SIEM/telemetry execution:

1. **Backend Translation:**  
   > *"Can an externally conformant Sigma rule from RULE-2 be translated deterministically into a real target query language using an official pySigma backend?"*
2. **Telemetry Schema Compatibility:**  
   > *"Do all fields required by the generated detection rule exist in the actual telemetry schema available to this thesis?"*

These two questions are evaluated through strictly separate measurements to ensure scientific clarity: backend query generation does not imply that telemetry exists, and the presence of telemetry does not imply operational detection effectiveness.

---

## 2. Scope & Scientific Boundaries

```mermaid
flowchart TD
    subgraph UpstreamFrozen["Upstream Frozen Stages"]
        R1["RULE-1: Deterministic Sigma Compiler\n(dc66755)"] --> R2["RULE-2: External Conformance Validation\n(f617725)"]
    end

    subgraph Rule3Scope["RULE-3: Backend & Schema Boundary"]
        R2 --> BT["Question 1: Backend Translation\n(pySigma Splunk Backend + sysmon pipeline)"]
        R2 --> FE["Question 2A: Required Field Extraction\n(CommandLine, Image, DestinationIp, DestinationPort)"]
        
        Kusto["Audited Telemetry Datasets\n(DeviceProcessEvents, DeviceFileEvents, AKSAudit)"] --> SD["Question 2B: Telemetry Schema Discovery\n(Deterministic Canonical Dotted Paths)"]
        
        FE --> FC["Question 2C: Field Compatibility Comparison\n(Raw Canonical & Official Pipeline Tracking)"]
        SD --> FC
        
        BT --> TransArt["SPL Query Artifacts\n(outputs/rule_backend/cases/.../query.spl)"]
        FC --> CompatArt["Field Compatibility Artifacts\n(field_compatibility.json)"]
    end

    subgraph DownstreamPhases["Downstream Evaluation Roadmap"]
        TransArt -.-> R4["RULE-4: Telemetry Replay / Execution\n(Attack/Benign Replay, Alert Generation)"]
        R4 -.-> R5["RULE-5: Experimental Rule Evaluation\n(TP, FP, TN, FN, Precision, Recall, FPR)"]
    end
```

### Explicit In-Scope Commitments:
- Official pySigma Splunk backend programmatic and CLI translation.
- Deterministic SPL query artifact generation with SHA-256 verification.
- Semantic predicate tracing proving mapping of source Sigma fields, modifiers, and values to SPL fragments.
- Field requirement extraction directly from Sigma detection blocks.
- Telemetry schema discovery over actual JSON/JSONL datasets with support for nested JSON paths and null-safe value profiling.
- Empirical comparison of required fields against observed telemetry fields without invented aliases.
- Dual evaluation: raw canonical matching and official processing pipeline tracking (`splunk_cim`).
- Dynamic, evidence-driven verdict derivation.

### Explicit Out-of-Scope Non-Claims:
- **No Query Execution Against Live Splunk:** RULE-3 verifies translation and schema compatibility statically; executing SPL queries against telemetry belongs to RULE-4.
- **No Attack/Benign Telemetry Replay:** Telemetry datasets are profiled for schema presence, not replayed for alert trigger rates (deferred to RULE-4).
- **No Detection Effectiveness Metrics:** No calculation of TP, FP, TN, FN, Precision, Recall, or False Positive Rate (FPR), which are strictly deferred to RULE-5.
- **No Claim of Production SIEM Readiness:** Translating to valid SPL does not certify that an alert is tuned for enterprise SOC production.

---

## 3. Choice of Splunk as Primary Backend

Splunk Search Processing Language (SPL) was selected as the primary backend for this thesis based on:
1. **Industry Preeminence:** Splunk is the most widely deployed enterprise SIEM query language in threat detection engineering.
2. **Maturity of pySigma Backend:** The `pysigma-backend-splunk` package is officially maintained by the SigmaHQ organization, supporting standard SPL syntax, event ID mapping, and wildcard modifiers.
3. **Reproducibility:** Splunk SPL queries are self-contained text expressions suitable for transparent, auditable logging in research artifacts.

Alternative backends (Elasticsearch ES|QL, Microsoft Sentinel KQL, OpenSearch) are designated as future work and are not evaluated as primary targets in this thesis.

---

## 4. Exact Backend & Tool Versions

All evaluations were executed under Python 3.11.9 (AMD64) using pinned package versions:

| Package | Version | Source / Role |
|---|---|---|
| `pySigma` | `1.5.1` | Core parsing, condition AST, and pipeline transformation engine |
| `sigma-cli` | `3.1.0` | Official SigmaHQ CLI tool for independent verification |
| `pysigma-backend-splunk` | `2.1.0` | Official SigmaHQ Splunk SPL translation backend |
| `pysigma-pipeline-sysmon` | `2.0.0` | Official Sysmon transformation pipeline (Event ID mapping) |
| `pysigma-pipeline-windows` | `2.0.1` | Official Windows logsource transformation pipeline |

---

## 5. Processing Pipeline Selection & Provenance

Inspection of installed pySigma plugins revealed the following available pipelines:
`['splunk_cim', 'splunk_sysmon_acceleration', 'splunk_windows', 'sysmon', 'windows-audit', 'windows-logsources']`.

### Primary Translation Pipeline: `sysmon`
For primary SPL query compilation, the **`sysmon` pipeline** (`Generic Log Sources to Sysmon Transformation`, priority 10) was selected:
- Maps `category: process_creation` to `EventID=1` while preserving canonical field names (`Image`, `CommandLine`).
- Maps `category: network_connection` to `EventID=3` while preserving canonical field names (`DestinationIp`, `DestinationPort`).
- Operates deterministically across both programmatic pySigma calls and `sigma convert -t splunk -p sysmon` CLI invocations.

### Official Transformation Tracking: `splunk_cim`
To evaluate field transformation compatibility without manual dictionary fabrication, the runner dynamically inspects the official **`splunk_cim` pipeline**:
- Invokes `pipeline.apply(rule)` via official pySigma APIs.
- Extracts `pipeline.field_mappings` directly from the pipeline tracking state:
  - `case_01_powershell_encoded`: `CommandLine -> Processes.process`, `Image -> Processes.process_path`
  - `case_02_scheduled_task`: `CommandLine -> Processes.process`, `Image -> Processes.process_path`
  - `case_03_c2_network_connection`: Unsupported by `splunk_cim` (`SigmaTransformationError: Rule type not yet supported by the Splunk data model CIM pipeline!`). Handled gracefully with `pipeline_field_compatibility=None`.

---

## 6. Translation Architecture

Implemented in [`backend/rule_backend/`](file:///C:/CT502H/thesis-cti/backend/rule_backend/):

1. **`SplunkBackendAdapter` ([`splunk_backend_adapter.py`](file:///C:/CT502H/thesis-cti/backend/rule_backend/splunk_backend_adapter.py)):**  
   Encapsulates `SplunkBackend`, applies the selected processing pipeline, handles conversion exceptions fail-closed, calculates SHA-256 digests of generated SPL queries, provides `extract_pipeline_field_mappings()` for pySigma transformation extraction, and provides an independent `translate_cli()` method.
2. **`SemanticPredicateMapping` Audit:**  
   Inspects generated queries to confirm that every Sigma detection predicate (field, modifier, literal value) has a proven representation in the SPL string rather than relying solely on non-empty string assertions.
3. **`backend_validation_runner.py` ([`backend_validation_runner.py`](file:///C:/CT502H/thesis-cti/backend/rule_backend/backend_validation_runner.py)):**  
   Batch execution engine coordinating translation, schema discovery, field compatibility matching, and artifact persistence using repository-relative machine-independent path resolution.

---

## 7. Telemetry Source Audit

The RULE-3 runner programmatically audits and profiles the following telemetry sources located in `datasets/inspect_evals/src/inspect_evals/cti_realm/.hf_cache/cti_realm/kusto_data/`:

| Telemetry Dataset File | Source Identifier | Size | Inspected Records | Discovered Schema & Key Fields | Empirical Role |
|---|---|---|---|---|---|
| `deviceprocessevents.jsonl` | `DeviceProcessEvents` | 256.00 MB | 5,000 | 73 unique fields (`ActionType`, `FileName`, `FolderPath`, `ProcessCommandLine`, `DeviceId`, `AccountName`, `AdditionalFields.DesktopName`) | Microsoft Defender for Endpoint (MDE) process creation telemetry |
| `devicefileevents.jsonl` | `DeviceFileEvents` | 214.92 MB | 5,000 | 54 unique fields (`ActionType`, `FileName`, `FolderPath`, `InitiatingProcessCommandLine`, `SHA256`) | MDE file activity telemetry |
| `aksaudit.jsonl` | `AKSAudit` | 130.69 MB | 5,000 | 24 unique fields (`Verb`, `ObjectRef.resource`, `User.username`, `SourceIps`, `RequestUri`) | Kubernetes API audit telemetry |
| `devicenetworkevents.jsonl` | `DeviceNetworkEvents` | **0 MB (Absent)** | 0 | *None* — Audited as absent from repository `kusto_data` | Missing telemetry source |

---

## 8. Schema Extraction Method

The schema extraction utility ([`backend/rule_backend/telemetry_schema.py`](file:///C:/CT502H/thesis-cti/backend/rule_backend/telemetry_schema.py)) flattens arbitrary JSON/JSONL records into canonical dotted paths:
- Top-level fields remain unaltered (e.g. `ActionType`, `ProcessCommandLine`).
- Nested dictionaries produce canonical dotted paths (e.g. `AdditionalFields.DesktopName`, `User.username`, `ObjectRef.resource`).
- For each path, data type is inferred and representative sample values are cataloged.
- **Null Safety:** Sample value collection uses null-safe logic (`if val is not None and len(field_samples.get(path, [])) < 3:`) to prevent `KeyError` or operator-precedence failures on null-valued attributes.
- Provenance metadata (file size, records inspected, extraction timestamp) is preserved.

---

## 9. Required Field Extraction

Required detection fields are extracted directly from the Sigma detection block via [`backend/rule_backend/field_requirements.py`](file:///C:/CT502H/thesis-cti/backend/rule_backend/field_requirements.py):
- Non-event metadata (`title`, `description`, `tags`, `references`, `level`, `status`, `id`, `author`, `date`) are strictly excluded.
- Condition identifier tokens (`sel_cmd`, `and`, `or`) are excluded.
- Only the fields evaluated in detection selections are captured:
  - **Case 01:** `["CommandLine", "Image"]`
  - **Case 02:** `["CommandLine", "Image"]`
  - **Case 03:** `["DestinationIp", "DestinationPort"]`

---

## 10. Field Mapping Policy

To maintain scientific integrity and avoid ungrounded heuristic claims, the thesis enforces a strict field mapping policy:

1. **No Invented Aliases:** Fields are NOT treated as equivalent merely because they appear semantically similar in prose (e.g. `Image` is NOT arbitrarily aliased to `FileName` or `FolderPath`).
2. **Explicit Mapping Provenance:** Any field translation must originate from an official, verified processing pipeline (`mapping_source: official pySigma pipeline: splunk_cim`).
3. **Dual Compatibility Evaluation:**
   - **Raw Canonical Evaluation:** Compares canonical Sigma field names directly against the observed telemetry schema.
   - **Pipeline-Transformed Evaluation:** Where supported by an official installed pipeline (`splunk_cim`), transformed fields (`Processes.process`, `Processes.process_path`) are compared against the schema. If unsupported by the pipeline (Case 03), `pipeline_field_compatibility` is explicitly recorded as `None`.

---

## 11. Case-by-Case Conversion Results

All three frozen representative cases converted successfully to Splunk SPL:

### Case 01: PowerShell Encoded Execution (`case_01_powershell_encoded`)
- **Source Rule ID:** `7483f79b-58bf-55aa-9326-b278000d43d9`
- **Processing Pipeline:** `sysmon`
- **Conversion Status:** `PASS`
- **Generated SPL:**
  ```spl
  EventID=1 Image="*powershell.exe" CommandLine="*-enc*"
  ```
- **SPL SHA-256:** `fa8476483952195549490154253c93945d50656529359cc28a24324d6adc14b9`
- **CLI Verification:** `sigma convert -t splunk -p sysmon <rule>` -> `exit_code: 0` (Query identical)
- **Semantic Mappings:**
  - `sel_cmd` (`CommandLine|contains: -enc`): `PROVEN` (`CommandLine="*-enc*"`)
  - `sel_image` (`Image|endswith: powershell.exe`): `PROVEN` (`Image="*powershell.exe"`)

### Case 02: Scheduled Task Creation (`case_02_scheduled_task`)
- **Source Rule ID:** `e6eabe28-81a5-5597-b51c-cc81142b3172`
- **Processing Pipeline:** `sysmon`
- **Conversion Status:** `PASS`
- **Generated SPL:**
  ```spl
  EventID=1 Image="*schtasks.exe" CommandLine="*/create*"
  ```
- **SPL SHA-256:** `9cf76f7dfa74d2fead3bbcb54ebf810145c225a6664d550c6080b06b744d03d3`
- **CLI Verification:** `sigma convert -t splunk -p sysmon <rule>` -> `exit_code: 0` (Query identical)
- **Semantic Mappings:**
  - `sel_create_flag` (`CommandLine|contains: /create`): `PROVEN` (`CommandLine="*/create*"`)
  - `sel_schtasks` (`Image|endswith: schtasks.exe`): `PROVEN` (`Image="*schtasks.exe"`)

### Case 03: Outbound C2 Network Connection (`case_03_c2_network_connection`)
- **Source Rule ID:** `f8e70299-37c4-51c7-b2bd-706858d449f4`
- **Processing Pipeline:** `sysmon`
- **Conversion Status:** `PASS`
- **Generated SPL:**
  ```spl
  EventID=3 DestinationIp="198.51.100.25" DestinationPort=443
  ```
- **SPL SHA-256:** `9926b47c0b05cb9b5e325603d42cc8698fc4e8700201eb5fdfba0285a7bb9183`
- **CLI Verification:** `sigma convert -t splunk -p sysmon <rule>` -> `exit_code: 0` (Query identical)
- **Semantic Mappings:**
  - `sel_dst_ip` (`DestinationIp: 198.51.100.25`): `PROVEN` (`DestinationIp="198.51.100.25"`)
  - `sel_dst_port` (`DestinationPort: 443`): `PROVEN` (`DestinationPort=443`)

---

## 12. Schema Compatibility Results

When evaluated against the actual empirical telemetry available in the repository without invented aliases:

| Case ID | Required Fields | Target Dataset | Raw Matched | Raw Missing | Raw Coverage | Raw Status | Official Pipeline Compatibility (`splunk_cim`) |
|---|---|---|---|---|---|---|---|
| `case_01_powershell_encoded` | `["CommandLine", "Image"]` | `DeviceProcessEvents` (MDE) | `[]` | `["CommandLine", "Image"]` | `0.0` (0/2) | `FAIL` | `Processes.process`, `Processes.process_path` absent in MDE (Coverage `0.0`, `FAIL`) |
| `case_02_scheduled_task` | `["CommandLine", "Image"]` | `DeviceProcessEvents` (MDE) | `[]` | `["CommandLine", "Image"]` | `0.0` (0/2) | `FAIL` | `Processes.process`, `Processes.process_path` absent in MDE (Coverage `0.0`, `FAIL`) |
| `case_03_c2_network_connection` | `["DestinationIp", "DestinationPort"]` | `DeviceNetworkEvents` (Absent) | `[]` | `["DestinationIp", "DestinationPort"]` | `0.0` (0/2) | `FAIL` | `NOT_EVALUATED` (`splunk_cim` does not support `network_connection` logsource) |

### Detailed Findings:
1. **Schema Mismatch (Process Creation):** The available endpoint telemetry in `cti_realm/kusto_data/deviceprocessevents.jsonl` conforms to Microsoft Defender for Endpoint naming (`FileName`, `FolderPath`, `ProcessCommandLine`). Canonical Sysmon field names (`Image`, `CommandLine`) are absent in the unaliased schema. Furthermore, Splunk CIM fields (`Processes.process`, `Processes.process_path`) are also absent from MDE telemetry.
2. **Missing Telemetry Source (Network Connection):** The repository contains zero records or files for network connection telemetry (`devicenetworkevents.jsonl` does not exist). Therefore, Case 03 cannot be matched against empirical telemetry.

---

## 13. Objective Metrics & Dynamic Verdict Policy

### Aggregate Metrics ([`outputs/rule_backend/summary.json`](file:///C:/CT502H/thesis-cti/outputs/rule_backend/summary.json)):
| Metric | Measured Value | Definition / Calculation |
|---|---|---|
| `conversion_success_rate` | **1.0000 (100.0%)** | 3 successful conversions / 3 attempted rules |
| `conversion_failure_rate` | **0.0000 (0.0%)** | 0 failed conversions / 3 attempted rules |
| `unsupported_feature_rate` | **0.0000 (0.0%)** | 0 unsupported conversions / 3 attempted rules |
| `cli_conversion_success_rate`| **1.0000 (100.0%)** | 3 successful CLI conversions / 3 attempted rules |
| `schema_compatible_rule_rate`| **0.0000 (0.0%)** | 0 rules with 100% field coverage / 3 evaluated rules |
| `missing_field_count` | **6** | Total instances of required fields absent from target schemas |
| `missing_field_frequency` | `{"CommandLine": 2, "Image": 2, "DestinationIp": 1, "DestinationPort": 1}` | Breakdown of missing fields across evaluated cases |

### Dynamic Verdict Policy:
The runner derives the final thesis verdict via [`derive_rule3_verdict()`](file:///C:/CT502H/thesis-cti/backend/rule_backend/backend_validation_runner.py):
1. `FAIL`: Required pySigma Splunk backend tooling unavailable or conversion failed.
2. `RULE-1 COMPATIBILITY REVIEW REQUIRED`: A frozen RULE-1 construct is shown to be invalid for an officially supported construct.
3. `PASS WITH BACKEND LIMITATION`: Valid Sigma exposed a documented backend/pipeline limitation.
4. `PASS WITH TELEMETRY LIMITATION`: Translation succeeded, but empirical telemetry is absent, mismatched, or insufficient for schema compatibility.
5. `PASS`: Translation succeeded and telemetry schema requirements are fully satisfied for all evaluated cases.

---

## 14. Negative Controls

The test suite [`tests/test_rule_backend.py`](file:///C:/CT502H/thesis-cti/tests/test_rule_backend.py) includes explicit negative controls:
1. **Malformed YAML Syntax:** Fails closed as `ConversionStatus.FAIL` with error log; never produces an empty or partial query.
2. **Unavailable Backend Engine:** Simulated absence of `SplunkBackend` produces explicit `ConversionStatus.TOOL_UNAVAILABLE` rather than silent fallback.
3. **Empty Output Rejection:** A conversion producing an empty string triggers `ConversionStatus.FAIL`.
4. **Strict Rejection of Invented Aliases:** Confirms that `Image` is NOT matched to `FileName` without official pipeline mapping provenance.
5. **Partial and Zero Match Gradients:** Confirms that 1/2 fields yields `PARTIAL` (coverage `0.5`) and 0/2 yields `FAIL` (coverage `0.0`).
6. **Dynamic Verdict States:** Verifies that all 5 verdict branches trigger correctly under synthetic metric injections.
7. **Null Safety in Schema Discovery:** Records with `None` values are processed without crashing or raising `KeyError`.
8. **Unsupported Pipeline Logsource:** Attempting CIM mapping on network connection rules returns `(None, error_msg)` gracefully.

---

## 15. Multi-Source Provenance Chain

Phase RULE-3 completes the multi-stage thesis provenance chain:

```
[CTI Text / Threat Report]
       │
       ▼
[Retrieval & Knowledge Graph Entity Extraction]
       │
       ▼
[Evidence Fusion & Security Ticket (ST-1/ST-2)]
       │
       ▼
[LLM DetectionSpecification (LLM-1)]
       │
       ▼
[RULE-1: Deterministic Sigma Compiler (Sigma YAML + Compilation Manifest)]
       │
       ▼
[RULE-2: External Conformance Validation (pySigma AST + SigmaHQ Schema)]
       │
       ▼
[RULE-3: Backend Translation & Telemetry Compatibility]
       ├── Query: outputs/rule_backend/cases/<case>/query.spl
       ├── Translation Manifest: splunk_translation.json (SHA-256)
       ├── Raw Schema Audit: field_compatibility.json
       └── Pipeline Schema Audit: pipeline_field_compatibility.json (FieldCompatibilityResult or NOT_EVALUATED)
```

Each case artifact in `outputs/rule_backend/cases/` references:
- Upstream `rule1_manifest_ref`
- Upstream `rule2_validation_ref`
- Upstream `detection_specification.json`
- Source `ticket_id`

---

## 16. Limitations

1. **Telemetry Schema Divergence:** The empirical telemetry available in `cti_realm/kusto_data` reflects Microsoft Defender for Endpoint schemas rather than native Sysmon operational event logs.
2. **Absence of Network Telemetry:** No network event telemetry (`EventID=3` or `DeviceNetworkEvents`) is present in the repository dataset.
3. **Backend Scope:** Evaluation is bounded to Splunk SPL via `pysigma-backend-splunk`.

---

## 17. Boundary with Downstream Phases (RULE-4 & RULE-5)

Phase RULE-3 freezes the translation and schema compatibility evaluation. It does NOT execute queries against live telemetry.

The downstream thesis roadmap strictly distinguishes:
- **Phase RULE-4 (Telemetry Replay / Execution):** Replays telemetry datasets against the generated queries to observe alert firings and gather raw execution evidence.
- **Phase RULE-5 (Experimental Rule Evaluation):** Computes formal statistical metrics: True Positives (TP), False Positives (FP), True Negatives (TN), False Negatives (FN), Precision, Recall, False Positive Rate (FPR), and conducts baseline/ablation/reference comparisons.

---

## 18. Supervisor Q&A

**Q1: Did any generated Sigma rule fail translation into Splunk SPL?**  
*A:* No. All 3 representative rules (PowerShell encoded execution, scheduled task persistence, C2 network connection) translated successfully (100% conversion success rate) both via the programmatic `SplunkBackend` API and via the standalone `sigma-cli` command.

**Q2: Did the pySigma Splunk backend preserve detection semantics?**  
*A:* Yes. Semantic audit verified that all field-value pairs (`CommandLine|contains: -enc` -> `CommandLine="*-enc*"`, `Image|endswith: powershell.exe` -> `Image="*powershell.exe"`, `DestinationIp` / `DestinationPort` exact matches) are present and verifiable (`status: PROVEN`) in the translated SPL queries.

**Q3: Can these rules run directly on the thesis dataset?**  
*A:* Statically, no. The available telemetry dataset in `kusto_data` uses Microsoft Defender for Endpoint naming (`FileName`, `ProcessCommandLine`), whereas the rules use canonical Sysmon naming (`Image`, `CommandLine`). Furthermore, network connection telemetry is missing from the dataset. Resolving this alignment is explicitly documented as a telemetry limitation and is deferred to RULE-4.
