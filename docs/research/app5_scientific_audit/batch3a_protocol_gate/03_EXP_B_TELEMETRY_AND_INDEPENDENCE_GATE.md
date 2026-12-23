# SIGMAGEN — APP-5 BATCH 3A: DELIVERABLE 3
# EXP-B TELEMETRY AND INDEPENDENCE GATE: LOGSOURCE COMPATIBILITY, EVENT RECONCILIATION, AND ATTRIBUTION AUDIT

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Phase:** APP-5 Batch 3A (Experimental Protocol Correction & Execution Gate)  
**Verification Date:** `2026-11-15T10:25:30+07:00`  
**Evaluation Standard:** Architectural Telemetry Compatibility & Epistemological Provenance Audit  

---

## 1. ARCHITECTURAL TELEMETRY COMPATIBILITY AUDIT

### 1.1 The Theoretical Assumption vs. Compiler Reality
In Batch 2 Deliverable 04, the proposed 8-event fixture for Case 04 mixed two distinct Windows telemetry sources:
- Sysmon Event ID 1: Process Creation (`process_creation` category)
- Sysmon Event ID 10: Process Access (`process_access` category)

### 1.2 Inspection of Core Pipeline Services
Direct inspection of the SigmaGen compilation and evaluation pipeline was conducted:

1. **Detection Specification Log Source Schema (`backend/detection_spec/detection_spec_validator.py`):**
   ```python
   # spec.log_source defines a single scalar category
   if spec.log_source.category:
       cat_norm = spec.log_source.category.lower().strip()
   ```
   A `DetectionSpecification` supports exactly **one** log source category per generated rule.

2. **Deterministic Sigma Compiler (`backend/rule_generation/sigma_compiler.py`):**
   ```python
   logsource = SigmaLogSource(
       category=spec.log_source.category,
       product=spec.log_source.product,
       service=spec.log_source.service,
   )
   ```
   In standard Sigma specification and in `DeterministicSigmaCompiler`, a rule contains a single `logsource` block. A single rule cannot simultaneously declare `category: process_creation` and `category: process_access`.

3. **Rule Evaluator Required Fields Guard (`backend/rule_evaluation/evaluator.py`, lines 66–72):**
   ```python
   required_fields = list({p.field for p in rule.predicates})
   has_all_required = all(
       fld in ev.normalized_fields and ev.normalized_fields[fld] is not None
       for fld in required_fields
   )
   if not has_all_required:
       skipped_count += 1
       continue
   ```
   If a generated rule specifies predicates on `process_creation` fields (`Image`, `CommandLine`), and encounters a `process_access` event containing `SourceImage` and `TargetImage` (but lacking `CommandLine`), the evaluator triggers `has_all_required = False`.
   **The event is immediately skipped (`skipped_count += 1`) and excluded from confusion matrix evaluation.**

### 1.3 Architectural Conclusion
A single generated Sigma rule **cannot validly or interchangeably evaluate both Sysmon Event ID 1 and Event ID 10**.  
Mixing both categories in a single 8-event benchmark without category scoping would corrupt evaluation by generating unexplained `SKIPPED` events or false negative anomalies.

---

## 2. TWO-TIER BENCHMARK DESIGN FOR EXP-B

To respect the frozen single-category architecture without fabricating synthetic compatibility, EXP-B is formally structured into two distinct evaluation tiers:

```
                          [ EXP-B Evaluation Suite ]
                                      │
         ┌────────────────────────────┴────────────────────────────┐
         ▼                                                         ▼
 [ Tier 1: Primary Homogeneous ]           [ Tier 2: Diagnostic Cross-Category ]
    Process Creation Benchmark                   Process Access Challenge
  Logsource: process_creation                Logsource: process_access
  Fields: Image, CommandLine                 Fields: SourceImage, TargetImage
  8 Events (4 Attack, 4 Benign)              4 Events (2 Attack, 2 Benign)
  Evaluated in Confusion Matrix              Expected Status: SKIPPED (By Design)
```

### 2.1 Tier 1: Primary Homogeneous Benchmark (`process_creation`)
Target Log Source: `category: process_creation`, `product: windows`, `service: sysmon`.  
All 8 events consistently populate `Image` and `CommandLine`:

| Event ID | Sysmon ID | Command Line / Action Details | Ground Truth | Provenance / Justification |
| :---: | :---: | :--- | :---: | :--- |
| **EV-04-01** | Event 1 | `C:\Tools\procdump.exe -ma lsass.exe C:\Temp\lsass.dmp` | **ATTACK** | Atomic Red Team T1003.001 Test #1 |
| **EV-04-02** | Event 1 | `C:\Windows\System32\procdump64.exe -accepteula -ma lsass.exe` | **ATTACK** | Atomic Red Team T1003.001 64-bit variant |
| **EV-04-03** | Event 1 | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 672 C:\Temp\dump.bin full` | **ATTACK** | Atomic Red Team T1003.001 Comsvcs DLL Export |
| **EV-04-04** | Event 1 | `powershell.exe -c "rundll32.exe comsvcs.dll MiniDump (Get-Process lsass).Id out.dmp full"` | **ATTACK** | Atomic Red Team T1003.001 PowerShell reflection |
| **EV-04-05** | Event 1 | `C:\Windows\System32\WerFault.exe -u -p 1204 -s 512` (Target: `notepad.exe`) | **BENIGN** | Legitimate Windows Error Reporting crash dump |
| **EV-04-06** | Event 1 | `C:\Windows\System32\taskmgr.exe /v` | **BENIGN** | Legitimate Windows Task Manager process inspection |
| **EV-04-07** | Event 1 | `C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule` | **BENIGN** | Normal background service execution |
| **EV-04-08** | Event 1 | `C:\Windows\System32\cmd.exe /c "echo checking system process list"` | **BENIGN** | Administrative command line script execution |

### 2.2 Tier 2: Diagnostic Cross-Category Challenge (`process_access`)
Target Log Source: `category: process_access`, `product: windows`, `service: sysmon`.  
Evaluated separately to measure architectural category boundaries:

| Challenge ID | Sysmon ID | Telemetry Fields | Ground Truth | Expected Pipeline Behavior |
| :---: | :---: | :--- | :---: | :--- |
| **CH-04-01** | Event 10 | Source: `dump.exe`, Target: `lsass.exe`, Access: `0x1FFFFF` | **ATTACK** | `SKIPPED` (Missing `CommandLine` on Event 10) |
| **CH-04-02** | Event 10 | Source: `mimikatz.exe`, Target: `lsass.exe`, Access: `0x1410` | **ATTACK** | `SKIPPED` (Missing `CommandLine` on Event 10) |
| **CH-04-03** | Event 10 | Source: `csrss.exe`, Target: `lsass.exe`, Access: `0x1400` | **BENIGN** | `SKIPPED` (Missing `CommandLine` on Event 10) |
| **CH-04-04** | Event 10 | Source: `MsMpEng.exe`, Target: `lsass.exe`, Access: `0x1410` | **BENIGN** | `SKIPPED` (Missing `CommandLine` on Event 10) |

**Scientific Value of Tier 2:** Demonstrates empirically that Sigma rules compiled for `process_creation` fail closed on `process_access` telemetry without producing false positive or false negative misclassifications.

---

## 3. AUDIT OF CASE 04 INDEPENDENCE & PRIOR DEVELOPMENT EXPOSURE

### 3.1 Codebase Audit for Semantic Exposure
A comprehensive repository search for `T1003`, `lsass`, `procdump`, and `comsvcs` revealed:
- **Unit Test Exposure:**
  - `tests/test_evidence_fusion.py` (lines 620–655): Unit test verifying technique ID extraction specifically used `"T1003.001"` and `"Credential Dumping via LSASS"`.
  - `tests/test_security_ticket_enrichment.py` (lines 393, 752): Tested grounding of `"Mimikatz"` and `"LSASS"` to `T1003`.
  - `backend/test_retrieval_v1.py` (lines 246, 257): Tested retrieval queries containing `"credential access LSASS memory"`.
- **Knowledge Graph Exposure:**
  - `outputs/kg_v1/kg_v1_nodes.jsonl`: Contains the canonical entity `canonical_entity:attack_technique:T1003.001`.
- **Compiler / Prompt Exposure (Clean):**
  - Production prompt templates (`DetectionPromptBuilder`) and AST compiler heuristics (`DeterministicSigmaCompiler`) contain **zero** references to `lsass.exe`, `procdump.exe`, or `comsvcs.dll`.

### 3.2 Distinguishing String Absence from Semantic Independence
While `procdump.exe` and `comsvcs.dll` were not used to train or tune the Sigma compiler, `T1003.001` cannot be claimed as "100% blind to the repository" because unit tests and the Knowledge Graph already contain nodes for this technique.

### 3.3 Purging Unsupported Threat Actor Attribution
In Batch 2 Deliverable 04, the evaluation ticket stated:
`"threat_group": "APT-29 / Threat Actor UNC2452"`
- **Integrity Finding:** There is zero empirical trace in the repository linking this specific prompt or test fixture to APT-29 or UNC2452.
- **Correction:** The threat actor field is explicitly set to:
  `"threat_group": null`
  and described simply as an unattributed incident triage report.

### 3.4 Telemetry Provenance Clarification
The test events must **not** be presented as "independently captured real enterprise incident telemetry."  
They are **controlled, procedure-derived synthetic test fixtures** modeled directly after Atomic Red Team test definitions and standard Windows administrative execution baselines.

### 3.5 Formal Experiment Classification
To ensure total academic defensibility, the formal designation remains strictly:  
$$\mathbf{PROSPECTIVE\_CONTROLLED\_EVALUATION}$$

---

## 4. EXECUTION GATE VERDICT FOR EXP-B

### Formal Decision: **`READY_WITH_LIMITATIONS`**

| Gate Check | Evaluation Criterion | Audit Status | Evidence Reference |
| :---: | :--- | :---: | :--- |
| **G1** | Telemetry category compatibility | **PASS** | Tier 1 homogeneous benchmark established |
| **G2** | Cross-category handling defined | **PASS** | Tier 2 documented as diagnostic challenge |
| **G3** | Attribution unsupported claim | **RESOLVED** | Purged `APT-29` speculation; set to `null` |
| **G4** | Provenance documented | **PASS** | Labeled as procedure-derived ART fixtures |
| **G5** | Benchmark isolation enforced | **PASS** | Target path: `outputs/experiments/case_04_prospective_eval/benchmark_v2/` |
| **G6** | Runner script availability | **PENDING** | Requires authoring `scripts/run_prospective_eval_case04.py` in Batch 3B |

### Pre-Execution Acceptance Standard:
Methodological acceptance of EXP-B depends strictly on protocol execution fidelity, **not on achieving a predetermined recall or precision score**. Low recall or false alarms will be reported as authentic measurements of generalization boundaries.
