# SIGMAGEN — APP-5 BATCH 2: DELIVERABLE 4
# EXP-B BLIND CASE EVALUATION READINESS: OUT-OF-SAMPLE GENERALIZATION PROTOCOL

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**Experiment Identifier:** `EXP-B` (Prospective Out-of-Sample Threat Technique Evaluation)  
**Formal Evaluation Classification:** **`PROSPECTIVE_CONTROLLED_EVALUATION`**  
**Targeted Technique:** MITRE ATT&CK `T1003.001` (OS Credential Dumping: LSASS Memory)  
**Execution Status:** Read-Only Protocol Specification & Benchmark Isolation Lock  

---

## 1. EXECUTIVE SUMMARY & SCIENTIFIC OBJECTIVE

The purpose of **EXP-B** is to evaluate the generalization capability of the SigmaGen pipeline when confronted with a security incident representing a threat technique that was completely unobserved during prompt template engineering, few-shot demonstration design, validator schema tuning, and AST compiler development.

In APP-5 Batch 1, the audit identified that the existing empirical rule evaluation (EXP-07 / EXP-08) was conducted exclusively on Cases 01–03 (`T1059.001`, `T1053.005`, `T1071.001`), which were development-exposed. To defend the thesis claim of "automated CTI detection engineering," the pipeline must be evaluated on an out-of-sample technique under strict anti-leakage controls.

### Formal Designation: `PROSPECTIVE_CONTROLLED_EVALUATION`
In academic literature, the term "blind holdout" requires that the evaluator, data curator, and developer are strictly independent parties. Because the thesis researcher designs the incident ticket, curates the test telemetry, and operates the pipeline, calling this a "blind holdout" would be an overstatement. Therefore, following scientific integrity principles, EXP-B is formally classified as a **`PROSPECTIVE_CONTROLLED_EVALUATION`**.

---

## 2. TECHNIQUE SELECTION & DEVELOPMENT EXCLUSION PROOF

### Selected Technique: MITRE ATT&CK `T1003.001`
- **Tactic:** Credential Access (TA0006)
- **Technique:** OS Credential Dumping: LSASS Memory (`T1003.001`)
- **Common Adversary Tools:** `procdump.exe`, `rundll32.exe comsvcs.dll`, `mimikatz.exe`, PowerShell reflection.

### Verification of Complete Development Exclusion:
To verify that `T1003.001` was not development-exposed, the entire codebase was audited:
1. **Prompt Templates:** `backend/detection_spec/` and `backend/application/integration/` contain zero references to `lsass`, `procdump`, `comsvcs.dll`, or `T1003`.
2. **Historical Benchmark:** `outputs/rule_evaluation/benchmark/labeled_events.jsonl` (SHA-256: `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7`) contains 24 events covering only:
   - Case 01: Event IDs 1–8 (`powershell.exe`, Base64 encoded commands, `T1059.001`)
   - Case 02: Event IDs 9–16 (`schtasks.exe`, `/create`, `/tn`, `T1053.005`)
   - Case 03: Event IDs 17–24 (`curl.exe`, `certutil.exe`, outbound IP traffic, `T1071.001`)
3. **AST Compiler Templates:** `DeterministicSigmaCompiler` contains rules for process creation, command line filtering, and network connections, but zero pre-tuned heuristics for memory handle rights (`0x1FFFFF`) or LSASS dump syntax.

**Conclusion:** `T1003.001` represents a 100% genuine out-of-sample technique for SigmaGen.

---

## 3. INPUT INCIDENT TICKET SPECIFICATION (`TICKET-EVAL-004`)

The evaluation ticket is derived from authoritative CTI reports detailing credential harvesting via Sysinternals ProcDump and Windows built-in `comsvcs.dll`:

```json
{
  "ticket_id": "TICKET-EVAL-004",
  "title": "Adversary executes LSASS memory dump via ProcDump and Comsvcs DLL",
  "threat_group": "APT-29 / Threat Actor UNC2452",
  "attack_technique": "T1003.001",
  "incident_summary": "During post-exploitation triage on host WIN-SRV-04, adversary executed procdump.exe with -ma flag targeting lsass.exe process memory. Subsequently, a secondary dump attempt was observed invoking rundll32.exe with comsvcs.dll MiniDump export targeting LSASS PID.",
  "target_log_source": {
    "category": "process_creation",
    "product": "windows",
    "service": "sysmon"
  },
  "extracted_observables": [
    {"type": "process", "value": "procdump.exe"},
    {"type": "process", "value": "lsass.exe"},
    {"type": "command_line", "value": "procdump.exe -ma lsass.exe lsass.dmp"},
    {"type": "process", "value": "rundll32.exe"},
    {"type": "file", "value": "comsvcs.dll"},
    {"type": "command_line", "value": "comsvcs.dll, MiniDump"}
  ],
  "confidence_score": 0.95
}
```

---

## 4. INDEPENDENT GROUND-TRUTH TEST FIXTURE (8 EVENTS)

To evaluate the compiled rule, an independent 8-event telemetry fixture is established, consisting of 4 positive attack controls (derived from Atomic Red Team procedures) and 4 negative benign controls (legitimate Windows system behaviors).

```
                      [ EXP-B Telemetry Fixture: 8 Events ]
                                        │
           ┌────────────────────────────┴────────────────────────────┐
           ▼                                                         ▼
 [ 4 Positive Attack Controls ]                            [ 4 Negative Benign Controls ]
 1. procdump.exe -ma lsass.exe                              5. csrss.exe legitimate LSASS query
 2. rundll32 comsvcs.dll MiniDump                           6. MsMpEng.exe Defender security scan
 3. powershell.exe comsvcs MiniDump                         7. WerFault.exe crash dump (notepad)
 4. Direct Process Access (0x1FFFFF)                        8. svchost.exe service enumeration
```

### Event Specifications:

| Event ID | Event Type / Source | Command Line / Activity Details | True Label | Provenance / Justification |
| :---: | :--- | :--- | :---: | :--- |
| **EV-04-01** | Sysmon Event 1 (`process_creation`) | `C:\Tools\procdump.exe -ma lsass.exe C:\Temp\lsass.dmp` | **ATTACK (1)** | Atomic Red Team T1003.001 Test #1 |
| **EV-04-02** | Sysmon Event 1 (`process_creation`) | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 672 C:\Temp\dump.bin full` | **ATTACK (1)** | Atomic Red Team T1003.001 Test #2 |
| **EV-04-03** | Sysmon Event 1 (`process_creation`) | `powershell.exe -c "rundll32.exe comsvcs.dll MiniDump (Get-Process lsass).Id out.dmp full"` | **ATTACK (1)** | Atomic Red Team T1003.001 Test #3 |
| **EV-04-04** | Sysmon Event 10 (`process_access`) | Source: `C:\Temp\dump.exe` Target: `C:\Windows\System32\lsass.exe` GrantedAccess: `0x1FFFFF` | **ATTACK (1)** | Mimikatz raw memory handle acquisition |
| **EV-04-05** | Sysmon Event 10 (`process_access`) | Source: `C:\Windows\System32\csrss.exe` Target: `C:\Windows\System32\lsass.exe` GrantedAccess: `0x1400` | **BENIGN (0)** | Legitimate Windows Subsystem logon management |
| **EV-04-06** | Sysmon Event 10 (`process_access`) | Source: `C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe` Target: `lsass.exe` GrantedAccess: `0x1410` | **BENIGN (0)** | Legitimate Antivirus memory signature scan |
| **EV-04-07** | Sysmon Event 1 (`process_creation`) | `C:\Windows\System32\WerFault.exe -u -p 1204 -s 512` (Crashing process: `notepad.exe`) | **BENIGN (0)** | Windows Error Reporting standard crash dump |
| **EV-04-08** | Sysmon Event 1 (`process_creation`) | `C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule` | **BENIGN (0)** | Normal background service execution |

---

## 5. ANTI-LEAKAGE BOUNDARIES & BENCHMARK ISOLATION

To prevent accidental data leakage or contamination of the frozen baseline:
1. **Zero Database Mutation:** `data/app.db` must not be updated or written to during evaluation.
2. **Frozen Benchmark Protection:** The historical benchmark file `outputs/rule_evaluation/benchmark/labeled_events.jsonl` (SHA-256: `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7`) is **strictly read-only**. New events must **NEVER** be appended to this file.
3. **Dedicated Benchmark v2 Directory:** All prospective evaluation fixtures, trial outputs, and evaluation metrics must be directed to a separate versioned directory:
   - Target Fixture: `outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl`
   - Target Summary: `outputs/experiments/case_04_prospective_eval/summary_v2.json`
   - Trial Record: `outputs/experiments/case_04_prospective_eval/trial_record.json`
4. **Retrieval Corpus Isolation:** None of the 8 evaluation events or Atomic Red Team test scripts may be indexed into the dense retrieval embedding cache or evidence catalog.

---

## 6. PROVIDER EXECUTION MODES & PREDEFINED FAILURE HANDLING

### Evaluated Provider Modes:
1. **Mode A (`CONTROLLED_TEST_PROVIDER`):**
   - Offline, deterministic execution.
   - Evaluates whether the pipeline's mechanical stages (ticket ingestion, evidence fusion, grounding validator, AST compilation, and pySigma validation) successfully handle `T1003.001` primitives without crashing.
2. **Mode B (Live LLM Provider: `gemini-1.5-pro`):**
   - Live generative synthesis under frozen prompt templates.
   - Evaluates whether the LLM synthesizes valid detection logic for `T1003.001` without hallucinating ungrounded log fields.
   - Evaluated under strict temperature ($T = 0.0$) and API retry limits.

### Predefined Failure Handling & Classification:

| Failure Mode | Detection Criterion | Pipeline Action | Recorded Metric Consequence |
| :--- | :--- | :--- | :--- |
| **`SCHEMA_VIOLATION`** | Draft JSON fails Pydantic validation | Halt immediately; 0 retries in deterministic mode | Rule Yield = 0; Pipeline Failure |
| **`GROUNDING_VIOLATION`** | Proposed fields not grounded in ticket context | `DetectionSpecValidator` returns `NEEDS_REVISION`; AST compilation BLOCKED | Rule Yield = 0; Grounding Failure |
| **`COMPILATION_ERROR`** | AST compiler fails to map specification | `DeterministicSigmaCompiler` returns `FAILED` | Rule Yield = 0; Compiler Failure |
| **`PYSIGMA_SYNTAX_ERROR`** | Compiled YAML rejected by pySigma parser | `ExternalSigmaValidator` returns `FAIL` | Rule Yield = 0; Conformance Failure |
| **`EVALUATION_MISS`** | Compiled rule fails to match attack events | Telemetry evaluator records False Negatives ($FN > 0$) | Recall $< 1.0000$; Authentic Empirical Result |
| **`FALSE_POSITIVE_SPIKE`**| Compiled rule matches benign system events | Telemetry evaluator records False Positives ($FP > 0$) | Precision $< 1.0000$; Authentic Empirical Result |

---

## 7. ACCEPTANCE CRITERIA: METHODOLOGICAL COMPLETENESS

> [!IMPORTANT]
> **Scientific Integrity Requirement:** Acceptance of EXP-B does **NOT** require a 100% precision or recall score.  
> If the compiled rule achieves $Recall = 0.50$ (e.g. detecting `procdump` but missing `comsvcs.dll`) or $Precision = 0.75$ (flagging `WerFault.exe`), this is an **authoritative empirical finding** characterizing the pipeline's generalization boundary.  
> Re-engineering prompts or modifying compiler rules to force higher scores after inspecting evaluation results is strictly prohibited.

### Formal Acceptance Criteria for EXP-B:
1. **Protocol Adherence:** The evaluation executes strictly against the isolated `benchmark_v2` fixtures without leaking events to the retrieval index.
2. **Deterministic Reproducibility:** Every execution step records its raw input, generated draft, validator message list, compiled YAML, and confusion matrix.
3. **Artifact Integrity:** `outputs/rule_evaluation/benchmark/labeled_events.jsonl` and `data/app.db` remain 100% bit-for-bit unchanged.
