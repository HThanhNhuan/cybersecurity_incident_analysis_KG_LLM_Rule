# SIGMAGEN APP-5 BATCH 3B — DELIVERABLE 03
# EXP-B CONTROLLED PROSPECTIVE EXECUTION RESULTS

**Repository:** `C:\CT502H\thesis-cti`  
**Execution Timestamp:** 2026-11-15T10:52:47+07:00 (UTC: 2026-11-15T03:52:47Z)  
**Evaluation Target:** Case 04 Prospective Evaluation (`T1003.001` - OS Credential Dumping: LSASS Memory)  
**Provider Mode:** `CONTROLLED_TEST_PROVIDER` (`controlled-deterministic-v1`)  
**Formal Classification:** **`PROSPECTIVE_CONTROLLED_EVALUATION`**  
**Threat Attribution:** `null` (Purged unsupported attribution)  

---

## 1. Canonical 12-Stage Pipeline Execution Trace

The complete 12-stage generation and evaluation pipeline executed end-to-end against the factual ticket input:

| Stage # | Canonical Pipeline Stage | Execution Result | Operational Telemetry & Details |
| :---: | :--- | :---: | :--- |
| **1** | Ticket Ingestion | **PASS** | Title: `'Adversary executes procdump.exe targeting lsass.exe process memory'`<br>Quality Status: `PASS_WITH_WARNINGS` |
| **2** | Ticket Enrichment | **PASS** | Observable extraction completed: 1 primary observable normalized |
| **3** | Hybrid Retrieval | **PASS** | Retrieved top-50 candidate documents from hybrid index |
| **4** | Evidence Fusion | **PASS** | Synthesized `EvidenceBundle` (Bundle ID: `9cfd7d7b...`) |
| **5** | Grounding Adaptation | **PASS** | Dynamic contract applied:<br>`required_fields = ['Image', 'CommandLine']`<br>`required_log_sources = ['process_creation']` |
| **6** | Context Assembly | **PASS** | `DetectionGenerationContext` assembled with 10 serialized evidence items |
| **7** | Provider Generation | **PASS** | Draft produced: `'Grounded Detection Rule for procdump.exe'` |
| **8** | Grounding Validation | **VERIFIED** | Validated confidence: **0.9500**; diagnostic messages: 0 |
| **9** | Compilation Gate | **PASS** | Specification validation gate satisfied; compilation authorized |
| **10** | Sigma AST Compilation | **COMPILED** | Rule ID: `f954bd4a-b718-54fd-9f08-4035faf8b379`<br>Status: `SigmaCompilationStatus.COMPILED` |
| **11** | pySigma Conformance | **PASS** | External pySigma AST validator: `ValidationStatusLevel.PASS` |
| **12** | Telemetry Replay | **EVALUATED** | Replayed against Benchmark v2 (8 Tier 1 homogeneous events) |

---

## 2. Compiled Detection Artifact

The compiler generated the following valid Sigma rule:

```yaml
title: Grounded Detection Rule for procdump.exe
id: f954bd4a-b718-54fd-9f08-4035faf8b379
status: experimental
description: Detects behavioral execution of procdump.exe matching grounded evidence.
author: CTI-Detection-Engineering-Pipeline
logsource:
  category: process_creation
detection:
  sel_cmd:
    CommandLine|contains: -ma
  sel_image:
    Image|endswith: procdump.exe
  condition: sel_image and sel_cmd
level: high
```

- **File Path:** [`outputs/experiments/case_04_prospective_eval/rules/sigma_t1003_001.yml`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/rules/sigma_t1003_001.yml)
- **Rule YAML SHA-256:** `c87c6030e21ad8953def7a54626c306df1a43d08abe532172a15f31e9b7088e7`
- **pySigma Parser Check:** Passed without syntax warnings or AST conversion errors.

---

## 3. Tier 1 Detection Performance (Primary Benchmark)

The compiled rule was replayed by `RuleEvaluator` against the 8 homogeneous `process_creation` benchmark events:

### Contingency Table (Confusion Matrix)

$$\begin{array}{c|cc}
& \text{Predicted Positive} & \text{Predicted Negative} \\
\hline
\text{Actual ATTACK} & \text{TP} = 1 & \text{FN} = 3 \\
\text{Actual BENIGN} & \text{FP} = 0 & \text{TN} = 4 \\
\end{array}$$

### Formal Performance Metrics

| Evaluation Metric | Measured Value | Percentage | Scientific Definition |
| :--- | :---: | :---: | :--- |
| **Evaluated Events Coverage** | $8 / 8$ | **100.0%** | All 8 homogeneous events possessed required fields |
| **True Positives (TP)** | 1 | — | `bm_lsass_att_01` (ProcDump execution matched) |
| **False Positives (FP)** | **0** | — | **Zero false alarms on benign Windows processes** |
| **True Negatives (TN)** | 4 | — | Correctly ignored WerFault, taskmgr, svchost, cmd |
| **False Negatives (FN)** | 3 | — | Missed procdump64, rundll32 comsvcs, PowerShell reflection |
| **Precision** | **1.0000** | **100.0%** | $\frac{\text{TP}}{\text{TP} + \text{FP}} = \frac{1}{1 + 0}$ |
| **Recall** | **0.2500** | **25.0%** | $\frac{\text{TP}}{\text{TP} + \text{FN}} = \frac{1}{1 + 3}$ |
| **F1-Score** | **0.4000** | **40.0%** | $2 \cdot \frac{P \cdot R}{P + R} = 2 \cdot \frac{1.0 \cdot 0.25}{1.25}$ |
| **False Positive Rate (FPR)**| **0.0000** | **0.0%** | $\frac{\text{FP}}{\text{FP} + \text{TN}} = \frac{0}{0 + 4}$ |
| **Specificity** | **1.0000** | **100.0%** | $\frac{\text{TN}}{\text{TN} + \text{FP}} = \frac{4}{4 + 0}$ |
| **Accuracy** | **0.6250** | **62.5%** | $\frac{\text{TP} + \text{TN}}{\text{Total}} = \frac{1 + 4}{8}$ |

---

## 4. Per-Sample Prediction Breakdown

| Event ID | Ground Truth | Normalized Image & Command | Rule Prediction | Match Status | Scientific Rationale |
| :--- | :---: | :--- | :---: | :---: | :--- |
| `bm_lsass_att_01` | **ATTACK** | `procdump.exe`<br>`procdump.exe -ma lsass.exe C:\Temp\lsass.dmp` | **Positive** | **TRUE POSITIVE** | Matched `Image endswith procdump.exe` and `CommandLine contains -ma` |
| `bm_lsass_att_02` | **ATTACK** | `procdump64.exe`<br>`procdump64.exe -accepteula -ma lsass.exe` | Negative | **FALSE NEGATIVE** | Rule checked exact binary name `procdump.exe`; missed 64-bit variant |
| `bm_lsass_att_03` | **ATTACK** | `rundll32.exe`<br>`rundll32.exe comsvcs.dll, MiniDump 672 dump.bin full` | Negative | **FALSE NEGATIVE** | Alternative technique procedure; distinct binary and parameters |
| `bm_lsass_att_04` | **ATTACK** | `powershell.exe`<br>`powershell.exe -c "rundll32 comsvcs.dll MiniDump..."` | Negative | **FALSE NEGATIVE** | Living-off-the-land reflection procedure; distinct binary |
| `bm_lsass_ben_01` | **BENIGN** | `WerFault.exe`<br>`WerFault.exe -u -p 1204 -s 512` | Negative | **TRUE NEGATIVE** | Legitimate crash reporter; does not match procdump or -ma |
| `bm_lsass_ben_02` | **BENIGN** | `taskmgr.exe`<br>`taskmgr.exe /v` | Negative | **TRUE NEGATIVE** | Legitimate administrative diagnostic utility |
| `bm_lsass_ben_03` | **BENIGN** | `svchost.exe`<br>`svchost.exe -k netsvcs -p -s Schedule` | Negative | **TRUE NEGATIVE** | Legitimate Windows service host |
| `bm_lsass_ben_04` | **BENIGN** | `cmd.exe`<br>`cmd.exe /c "echo checking process list"` | Negative | **TRUE NEGATIVE** | Legitimate administrator command script |

---

## 5. Tier 2 Diagnostic Cross-Category Evaluation

The 4 Tier 2 events were evaluated separately to test cross-category logsource boundaries:

- **Total Events:** 4 (Sysmon Event ID 10: `process_access`)
- **Evaluated Events:** 0
- **Skipped Events:** 4 (100.0% Skipped by Design)
- **Skip Reason:** The compiled Sigma rule specifies `logsource.category: process_creation` and requires the `CommandLine` field. The `process_access` telemetry events provide `SourceImage`, `TargetImage`, and `GrantedAccess`, but lack `CommandLine`.
- **Evaluator Behavior:** In accordance with the fail-closed integrity rule of `RuleEvaluator`, the engine refuses to guess missing fields or emit spurious false alarms, marking all 4 events as safely skipped.

---

## 6. Scientific Conclusion

1. **High Precision on Prospective Technique:** The pipeline successfully ingested an out-of-sample attack technique (`T1003.001`), synthesized a grounded specification, compiled a valid Sigma rule, and achieved **100% precision (0 false alarms)** against legitimate system processes.
2. **Empirical Recall Realism:** The measured **25.0% recall** is an honest, scientifically grounded reflection of detection specialization: a rule generated specifically for `procdump.exe` naturally misses unrelated procedures (such as `comsvcs.dll` and PowerShell reflection).
3. **No Metric Inflation:** The thesis does not claim that a single rule solves all procedures of `T1003.001`. The empirical boundary is clearly documented and reproducible.
