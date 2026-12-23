# SIGMAGEN APP-5 BATCH 3B — DELIVERABLE 02
# EXP-B RUNNER ARCHITECTURE & FIXTURE VALIDATION

**Repository:** `C:\CT502H\thesis-cti`  
**Evaluation Target:** Case 04 Prospective Evaluation (`T1003.001` - OS Credential Dumping: LSASS Memory)  
**Runner Implementation:** [`scripts/run_prospective_eval_case04.py`](file:///C:/CT502H/thesis-cti/scripts/run_prospective_eval_case04.py)  
**Isolated Benchmark Fixture:** [`outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl)  
**Benchmark SHA-256:** `17a6080db6c8b4e2ed94cebd7fc683ec9ff748d9be831cfaa36f25c5d35b4ff7`  

---

## 1. Architectural Design & Pipeline Integration

To satisfy the methodological requirements of **APP-5 Batch 3A**, a dedicated prospective evaluation runner was implemented in [`scripts/run_prospective_eval_case04.py`](file:///C:/CT502H/thesis-cti/scripts/run_prospective_eval_case04.py).

The runner adheres strictly to the following architectural design principles:
1. **Pure Pipeline Orchestration:** The runner invokes the production backend classes directly without altering or monkey-patching their internal logic:
   - `TicketIngestionService` (Stage 1)
   - `TicketEnrichmentService` (Stage 2)
   - `HybridRetriever` & `EvidenceFusionService` (Stages 3 & 4)
   - `GroundingContractAdapter` (Stage 5)
   - `DetectionContextAssembler` & `DetectionPromptBuilder` (Stage 6)
   - `ControlledDemoLLMProvider` (Stage 7)
   - `DetectionSpecValidator` (Stage 8)
   - Unverified Draft Compilation Gate (Stage 9)
   - `DeterministicSigmaCompiler` (Stage 10)
   - `ExternalSigmaValidator` (Stage 11)
   - `RuleEvaluator` (Stage 12)
2. **Zero Modification to Core Algorithm Weights:** No changes were made to BM25 weights, dense similarity parameters, graph hop depths, or fusion thresholds.
3. **Strict Offline Containment:** The runner operates exclusively with the deterministic offline mock provider (`ControlledDemoLLMProvider`). External network requests to commercial LLM APIs are completely prohibited.

---

## 2. Input Contract Adherence & Anti-Leakage Controls

In previous prospective evaluation sketches, input tickets frequently leaked downstream ground truth (e.g. by passing the ground-truth ATT&CK ID in the ticket body or asserting speculative threat actor attributions such as "APT-29").

The EXP-B runner enforces strict input contract boundaries:

```python
def build_case_04_raw_input() -> RawSecurityTicketInput:
    page_title = "Adversary executes procdump.exe targeting lsass.exe process memory"
    raw_text = (
        "process_creation event observed on host WIN-SRV-04: "
        "adversary executed command_line=\"procdump.exe -ma lsass.exe lsass.dmp\" "
        "targeting lsass.exe memory dump."
    )
    return RawSecurityTicketInput(
        source="analyst_manual",
        page_title=page_title,
        raw_text=raw_text,
        severity="high",
    )
```

### Anti-Leakage Invariants Verified
- **No Evaluation Labels:** The input ticket contains no `ground_truth_label`, `expected_rule`, or `attack_technique` metadata field.
- **Attribution Purged:** Threat actor attribution is strictly set to `threat_group: null`. The system does not emit unverified claims linking the incident to APT-29.
- **Realistic Telemetry Narrative:** The input represents an authentic Tier-1 SOC analyst ticket containing observable filenames (`procdump.exe`, `lsass.exe`) and command-line flags (`-ma`).

---

## 3. Dynamic Grounding Contract Adaptation

In Stage 5, the pipeline executes `GroundingContractAdapter.apply_grounding(bundle, enr_ticket)`.

Because Case 04 involves process execution telemetry, the adapter dynamically binds the detection context:
- **`required_log_sources`**: `['process_creation']`
- **`required_fields`**: `['Image', 'CommandLine']`

This binding ensures that the downstream LLM prompt explicitly instructs the generator to target `process_creation` telemetry and employ `Image` and `CommandLine` predicates, preventing hallucination of arbitrary or unsupported schema fields.

---

## 4. Two-Tier Benchmark Structure

To resolve the evaluation ambiguity identified in Batch 2 (where Sysmon Event ID 10 process access events were mixed with process creation events), EXP-B introduces a formal **Two-Tier Benchmark**:

```
outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl
(Total: 12 events, SHA-256: 17a6080db6c8b4e2ed94cebd7fc683ec9ff748d9be831cfaa36f25c5d35b4ff7)
│
├── Tier 1: Primary Homogeneous Benchmark (8 events)
│   ├── 4 Attack Positive Controls (Atomic Red Team T1003.001 procedures)
│   └── 4 Benign Negative Controls (Legitimate Windows background executables)
│
└── Tier 2: Diagnostic Cross-Category Challenge (4 events)
    ├── 2 Attack Controls (Sysmon Event ID 10: Mimikatz LSASS handle acquisition)
    └── 2 Benign Controls (Sysmon Event ID 10: csrss.exe & MsMpEng.exe memory access)
```

### Tier 1 Event Manifest (Primary Benchmark — Homogeneous `process_creation`)

All 8 Tier 1 events contain normalized fields `Image` and `CommandLine`:

| Event ID | Label | Source Procedure / Description | Target Image | Command Line |
| :--- | :---: | :--- | :--- | :--- |
| `bm_lsass_att_01` | **ATTACK** | ART T1003.001 Test #1 (ProcDump LSASS Dump) | `procdump.exe` | `procdump.exe -ma lsass.exe C:\Temp\lsass.dmp` |
| `bm_lsass_att_02` | **ATTACK** | ART T1003.001 64-bit ProcDump variant | `procdump64.exe` | `procdump64.exe -accepteula -ma lsass.exe` |
| `bm_lsass_att_03` | **ATTACK** | ART T1003.001 Comsvcs DLL MiniDump export | `rundll32.exe` | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 672 C:\Temp\dump.bin full` |
| `bm_lsass_att_04` | **ATTACK** | ART T1003.001 PowerShell comsvcs reflection | `powershell.exe` | `powershell.exe -c "rundll32.exe comsvcs.dll MiniDump (Get-Process lsass).Id out.dmp full"` |
| `bm_lsass_ben_01` | **BENIGN** | Windows Error Reporting crash dump | `WerFault.exe` | `WerFault.exe -u -p 1204 -s 512` |
| `bm_lsass_ben_02` | **BENIGN** | Administrative task manager inspection | `taskmgr.exe` | `taskmgr.exe /v` |
| `bm_lsass_ben_03` | **BENIGN** | Standard background service execution | `svchost.exe` | `svchost.exe -k netsvcs -p -s Schedule` |
| `bm_lsass_ben_04` | **BENIGN** | Administrative command-line audit script | `cmd.exe` | `cmd.exe /c "echo checking system process list"` |

### Tier 2 Event Manifest (Diagnostic Cross-Category Challenge — `process_access`)

All 4 Tier 2 events model Sysmon Event ID 10 telemetry (`SourceImage`, `TargetImage`, `GrantedAccess`):

| Event ID | Label | Diagnostic Purpose | Source Image | Target Image | Granted Access |
| :--- | :---: | :--- | :--- | :--- | :---: |
| `bm_lsass_diag_att_01` | **ATTACK** | Direct LSASS handle acquisition (full access) | `dump.exe` | `lsass.exe` | `0x1FFFFF` |
| `bm_lsass_diag_att_02` | **ATTACK** | Mimikatz credential harvester access | `mimikatz.exe` | `lsass.exe` | `0x1410` |
| `bm_lsass_diag_ben_01` | **BENIGN** | Windows Subsystem inter-process logon | `csrss.exe` | `lsass.exe` | `0x1400` |
| `bm_lsass_diag_ben_02` | **BENIGN** | Defender Antivirus memory signature scan | `MsMpEng.exe` | `lsass.exe` | `0x1410` |

---

## 5. Fixture Isolation & Cryptographic Invariance

1. **Benchmark Isolation:** The benchmark events are persisted strictly under `outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl`.
2. **Historical Benchmark Untouched:** The historical frozen benchmark file at `outputs/rule_evaluation/benchmark/labeled_events.jsonl` was **not modified** (SHA-256 remains `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7`).
3. **Production Database Untouched:** `data/app.db` was accessed in read-only mode (SHA-256 remains `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`).

The runner setup and benchmark fixture validation are completely verified.
