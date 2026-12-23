# SIGMAGEN — APP-5 BATCH 3A: DELIVERABLE 4
# CORRECTED FROZEN EXPERIMENTAL PROTOCOLS: EXP-A AND EXP-B

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Phase:** APP-5 Batch 3A (Experimental Protocol Correction & Execution Gate)  
**Lock Timestamp:** `2026-11-15T10:26:00+07:00`  
**Integrity Purpose:** Final binding specification of experimental inputs, formulas, event fixtures, and failure modes prior to execution authorization.

---

## 1. PROTOCOL GOVERNANCE & SCIENTIFIC GUARDRAILS

To preserve absolute academic rigor and eliminate post-hoc rationalization:
1. **Zero Parameter Tuning:** Fusion weights, token limits, compiler mapping heuristics, and prompt templates are **permanently frozen**. No adjustment may be made in response to test outputs.
2. **Acceptance of Null Results:** A null treatment effect in EXP-A ($\Delta = 0.0000$) or an imperfect recall score in EXP-B ($Recall < 1.0000$) is an **authentic empirical measurement**. Neither may be masked, discarded, or re-engineered.
3. **Physical Isolation:** All prospective benchmark data and trial records must reside in separate versioned directories. The frozen production database and historical benchmark files are **strictly read-only**.

---

## 2. CORRECTED MASTER PROTOCOL: EXPERIMENT EXP-A (A0 VS. A1 ABLATION)

### 2.1 Experimental Objective
Empirically test whether disabling Knowledge Graph traversal (Arm A1: `NO_KG`) produces any measurable difference in detection specifications, compiled Sigma rules, or detection metrics compared to Knowledge Graph traversal (Arm A0: `KG_ASSISTED`).

### 2.2 Execution Parameters
- **Test Harness Script:** `scripts/run_no_kg_ablation_experiment.py`
- **Execution Mode:** Offline deterministic mock harness (`OfflineMockProvider`) with strict socket blocking (`enforce_network_isolation`).
- **Input Incident Ticket:** `TICKET-SMOKE-PS-001` (or test ticket).
- **Upstream Hybrid Retrieval:** Shared retrieval run producing identical candidate pool ($N = 50$).
- **Evidence Fusion Scoring:**
  - **Arm A0:** $w_{\text{retrieval}} = 0.40,\ w_{\text{graph}} = 0.25,\ w_{\text{source}} = 0.20,\ w_{\text{ticket}} = 0.15$ ($\sum w = 1.0000$).
  - **Arm A1:** $w_{\text{retrieval}} = 0.533333,\ w_{\text{graph}} = 0.000000,\ w_{\text{source}} = 0.266667,\ w_{\text{ticket}} = 0.200000$ ($\sum w = 1.000000$).
- **Context Character Limit:** 12,000 characters.
- **Validator & Compiler:**
  - `DetectionSpecValidator` (SHA-256: `f3e60d7a07cb6338a74bd5051d1101c8fcdffaded81ee375c95fadedee8ee4cf`)
  - `DeterministicSigmaCompiler` (SHA-256: `e4842516b3084d5ff615a958882b5fc481da18cb36bab2525e3edcfd1adfbcf4`)
- **Step Timeout:** 120.0s | **Pipeline Timeout:** 600.0s.

### 2.3 Output Specifications
- **Target Output Directory:** `outputs/experiments/no_kg_ablation/run_01/`
- **Primary Deliverables:**
  - `ablation_summary.json`: Multi-arm comparison summary.
  - `trial_TICKET-SMOKE-PS-001_A0_KG.json`: Full Stage 1–12 trace for Arm A0.
  - `trial_TICKET-SMOKE-PS-001_A1_NO_KG.json`: Full Stage 1–12 trace for Arm A1.
  - `NO_KG_ABLATION_REPORT.md`: Authoritative engineering markdown report.

### 2.4 Pre-Execution Expectations & Acceptance
- The harness will record 12/12 passing engineering checks.
- Under default weights and context limits, compiled rule YAML strings will be bit-for-bit identical ($\Delta = 0.0000$).
- If labeled event replay is performed, confusion matrices will be identical ($\Delta Precision = 0.0000, \Delta Recall = 0.0000$).
- If confusion matrix is not replayed, it must be recorded as `null`, never fabricated as zeros.

---

## 3. CORRECTED MASTER PROTOCOL: EXPERIMENT EXP-B (OUT-OF-SAMPLE EVALUATION)

### 3.1 Experimental Objective
Evaluate the generalization capacity of the grounded generation pipeline when ingesting an incident ticket for an out-of-sample MITRE ATT&CK technique: `T1003.001` (OS Credential Dumping: LSASS Memory).

### 3.2 Formal Classification
$$\mathbf{PROSPECTIVE\_CONTROLLED\_EVALUATION}$$

### 3.3 Corrected Incident Ticket Specification (`TICKET-EVAL-004`)
All unsupported threat actor attributions (e.g. APT-29 / UNC2452) are removed:

```json
{
  "ticket_id": "TICKET-EVAL-004",
  "title": "Adversary performs OS credential dumping from LSASS process memory",
  "threat_group": null,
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

### 3.4 Telemetry Benchmark Fixture Specifications (Version 2)
- **Target Fixture Path:** `outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl`
- **Tier 1: Primary Homogeneous Benchmark (8 Process Creation Events):**
  - **EV-04-01 (ATTACK):** `procdump.exe -ma lsass.exe C:\Temp\lsass.dmp`
  - **EV-04-02 (ATTACK):** `procdump64.exe -accepteula -ma lsass.exe`
  - **EV-04-03 (ATTACK):** `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 672 C:\Temp\dump.bin full`
  - **EV-04-04 (ATTACK):** `powershell.exe -c "rundll32.exe comsvcs.dll MiniDump (Get-Process lsass).Id out.dmp full"`
  - **EV-04-05 (BENIGN):** `WerFault.exe -u -p 1204 -s 512` (non-LSASS crash reporting)
  - **EV-04-06 (BENIGN):** `taskmgr.exe /v` (legitimate process monitoring)
  - **EV-04-07 (BENIGN):** `svchost.exe -k netsvcs -p -s Schedule` (system service)
  - **EV-04-08 (BENIGN):** `cmd.exe /c "echo checking system process list"` (administrative batch script)
- **Tier 2: Diagnostic Cross-Category Challenge (4 Process Access Events):**
  - **CH-04-01 through CH-04-04 (Sysmon Event ID 10):** Evaluated separately; expected outcome is `SKIPPED` due to required-field absence under single-category rule architecture.

### 3.5 Authorized Provider Execution Modes
1. **Controlled Mode (Deterministic Mock Pipeline Check):**
   - Uses `ControlledTestProvider`.
   - Verifies whether `T1003.001` observables pass grounding validation and compile to valid pySigma AST.
2. **Live LLM Mode (Generative Evaluation):**
   - Uses verified model: **`gemini-3.6-flash`**.
   - Sampling: `temperature=0.0`.
   - Quota Guard: Circuit breaker on HTTP 429 halts execution immediately without blind retries.

### 3.6 Output Specifications
- **Target Directory:** `outputs/experiments/case_04_prospective_eval/`
- **Deliverables:**
  - `benchmark_v2/labeled_events.jsonl`: 8 Tier 1 events + 4 Tier 2 events.
  - `rules/sigma_t1003_001.yml`: Compiled Sigma rule YAML.
  - `trial_record.json`: Complete 12-stage execution telemetry.
  - `summary_v2.json`: Formal confusion matrix, precision, recall, and false positive rate.

### 3.7 Acceptance Criteria: Methodological Completeness
- Predefined failure handling applies:
  - Draft invalid JSON $\implies$ `SCHEMA_VIOLATION` $\implies$ BLOCKED.
  - Ungrounded fields proposed $\implies$ `NEEDS_REVISION` $\implies$ BLOCKED.
  - Rule YAML invalid pySigma $\implies$ `PYSIGMA_FAIL` $\implies$ BLOCKED.
- If compiled rule achieves $Recall = 0.50$ (e.g. catches `procdump`, misses `comsvcs.dll`) or $Precision = 0.75$, this is accepted as an authentic measurement of model generalization boundaries.
