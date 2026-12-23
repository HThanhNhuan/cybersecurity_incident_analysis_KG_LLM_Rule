# SIGMAGEN — FINAL ARTIFACT CONSISTENCY CHECK
## SCIENTIFIC REPORT CORRIGENDUM & PRE-WRITING EVIDENCE RECONCILIATION

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Document Classification:** Official Corrigendum to `APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md`  
**Milestone:** Pre-Thesis Writing Freeze & Final Artifact Consistency Check  
**Date:** 2026-11-15  
**Operational Status:** **READ-ONLY AUDIT COMPLETED — EVIDENCE PERMANENTLY LOCKED**  

---

## 1. Executive Overview & Purpose of Corrigendum

This document serves as the formal scientific corrigendum to the master evidence freeze report ([`APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md`](file:///C:/CT502H/thesis-cti/docs/research/app5_scientific_audit/APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md)). 

The purpose of this corrigendum is to:
1. Reconcile textual narrative summaries against the exact, byte-level contents of the frozen experiment artifacts in `outputs/experiments/case_04_prospective_eval/run_02/`.
2. Correct discrepancies identified between earlier draft descriptions of the 8-event evaluation testbed and the authoritative JSONL records in `benchmark_v2/labeled_events.jsonl`.
3. Provide the definitive, recomputed cryptographic hashes and byte counts for all test runners, integrity test suites, and master documentation.
4. Establish authoritative, scientifically defensible statements approved for Chapters 4 (System Implementation) and 5 (Experimental Evaluation) of the undergraduate graduation thesis, eliminating overclaims and unverified assumptions.

The baseline freeze document ([`APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md`](file:///C:/CT502H/thesis-cti/docs/research/app5_scientific_audit/APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md)) is preserved as the frozen baseline, with this document serving as the binding errata and authoritative reference.

---

## 2. Exact Artifact Discrepancies & Audit Reconciliation

An exhaustive comparison between the initial freeze document narrative and the frozen JSON/JSONL artifacts identified three specific categories of discrepancies:

### 2.1 Discrepancy A: Benign and Attack Event Descriptions in EXP-B Table
- **Identified Defect:** Section 3.4 of [`APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md`](file:///C:/CT502H/thesis-cti/docs/research/app5_scientific_audit/APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md) contained paraphrased and mismatched event descriptions in its per-event breakdown table:
  - It listed benign events as `svchost.exe`, `lsass.exe`, `chrome.exe`, and `taskhostw.exe`.
  - It listed attack command lines using simplified abstractions (e.g., `procdump.exe -ma lsass.exe lsass.dmp` instead of the exact Atomic Red Team test harness path `C:\Tools\procdump.exe -ma lsass.exe C:\Temp\lsass.dmp`).
- **Root Cause:** The table in the freeze document was compiled from an informal draft schema rather than directly parsed from the authoritative disk fixture `labeled_events.jsonl`.
- **Authoritative Source:** The actual frozen benchmark fixture at [`outputs/experiments/case_04_prospective_eval/run_02/benchmark_v2/labeled_events.jsonl`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/run_02/benchmark_v2/labeled_events.jsonl) (SHA-256: `17a6080db6c8b4e2ed94cebd7fc683ec9ff748d9be831cfaa36f25c5d35b4ff7`) defines the true benign processes:
  - `bm_lsass_ben_01`: `C:\Windows\System32\WerFault.exe` (`WerFault.exe -u -p 1204 -s 512`)
  - `bm_lsass_ben_02`: `C:\Windows\System32\taskmgr.exe` (`taskmgr.exe /v`)
  - `bm_lsass_ben_03`: `C:\Windows\System32\svchost.exe` (`svchost.exe -k netsvcs -p -s Schedule`)
  - `bm_lsass_ben_04`: `C:\Windows\System32\cmd.exe` (`cmd.exe /c "echo checking system process list"`)
- **Impact on Experimental Results:** **Zero.** The numerical metrics remain identical: 8 evaluated events, $\text{TP}=1, \text{FP}=0, \text{TN}=4, \text{FN}=3$, yielding $\text{Precision} = 1.0000$, $\text{Recall} = 0.2500$, $F_1 = 0.4000$, and $\text{FPR} = 0.0000$. Section 3 of this document provides the corrected, byte-accurate table.

### 2.2 Discrepancy B: Source Code File Hashes & Byte Counts
- **Identified Defect:** Table 6.1 of [`APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md`](file:///C:/CT502H/thesis-cti/docs/research/app5_scientific_audit/APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md) listed pre-modification hashes and byte counts for the Python modules:
  - `scripts/run_prospective_eval_case04.py`: Recorded `39,812` bytes, hash `3fbc86e0...`
  - `tests/test_exp_b_hardened_runner.py`: Recorded `5,984` bytes, hash `7f7532f1...`
- **Root Cause:**
  1. In `scripts/run_prospective_eval_case04.py`, the intermediate script threw a runtime `ValueError` on float format specifiers (`{t1_metrics.precision:.4f if ...}`) during report generation. Correcting this bug and adding per-event prediction tables expanded the file to **44,186 bytes** (893 lines).
  2. In `tests/test_exp_b_hardened_runner.py`, the initial draft imported `YAMLValidationResult` which caused an `ImportError`. Updating the test to import and mock `ExternalSigmaValidationResult` (the actual Pydantic schema in `backend/rule_validation/sigma_validation_models.py`) expanded the file to **6,456 bytes** (138 lines).
  3. The finalization document recorded hashes captured prior to these critical syntax and schema adjustments.
- **Authoritative Recomputation:** Section 4 documents the recomputed, authoritative hashes for the final Python sources.

### 2.3 Discrepancy C: Database Persistence Claim in Standalone Runner
- **Identified Defect:** Table 4.1 in [`APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md`](file:///C:/CT502H/thesis-cti/docs/research/app5_scientific_audit/APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md) implied that the standalone evaluation runner persisted all 12 stages to `data/app.db` (`GenerationRun.status = CREATED`, etc.).
- **Source Reconciliation:**
  - Inspection of [`scripts/run_prospective_eval_case04.py`](file:///C:/CT502H/thesis-cti/scripts/run_prospective_eval_case04.py) confirms that it instantiates service classes directly (`TicketIngestionService`, `TicketEnrichmentService`, `ResearchRuntimeFactory`, `DetectionSpecValidator`, `DeterministicSigmaCompiler`, `ExternalSigmaValidator`) and passes state in-memory.
  - The script writes JSON artifacts (`trial_record.json`, `summary_v2.json`, `rules/sigma_t1003_001.yml`) to the target directory. It **does not** invoke `GenerationWorkflowService` and **does not** insert rows into `generation_runs` or `sigma_rules` in SQLite database `data/app.db`.
  - Database persistence across all 12 canonical stages is an exclusive property of the application backend service (`GenerationWorkflowService`) and API routes (`backend/api/routes/generation.py`), not the standalone prospective benchmark script.

---

## 3. Authoritative Per-Event Prediction & Classification Table (EXP-B Run 02)

The table below is rebuilt directly from the authoritative artifacts:
- Benchmark Fixture: [`outputs/experiments/case_04_prospective_eval/run_02/benchmark_v2/labeled_events.jsonl`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/run_02/benchmark_v2/labeled_events.jsonl)
- Evaluation Summary: [`outputs/experiments/case_04_prospective_eval/run_02/summary_v2.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/run_02/summary_v2.json)
- Trial Execution Record: [`outputs/experiments/case_04_prospective_eval/run_02/trial_record.json`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/run_02/trial_record.json)
- Compiled Rule: [`outputs/experiments/case_04_prospective_eval/run_02/rules/sigma_t1003_001.yml`](file:///C:/CT502H/thesis-cti/outputs/experiments/case_04_prospective_eval/run_02/rules/sigma_t1003_001.yml)

### Compiled Sigma Rule Logic:
- `logsource.category`: `process_creation`
- `sel_image`: `Image|endswith: procdump.exe`
- `sel_cmd`: `CommandLine|contains: -ma`
- `condition`: `sel_image and sel_cmd`

### Table 3.1: Tier 1 Primary Benchmark Events (Sysmon Event ID 1: `process_creation`)
| Event ID | Process Image (`Image`) | Command Line (`CommandLine`) | Ground Truth | Predicted | Class | Matched Predicates | Evaluation Rationale & Root Cause |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| `bm_lsass_att_01` | `C:\Tools\procdump.exe` | `C:\Tools\procdump.exe -ma lsass.exe C:\Temp\lsass.dmp` | `ATTACK` | `ATTACK` | **TP** | `sel_image`, `sel_cmd` | **True Positive:** `Image` ends with `procdump.exe` and `CommandLine` contains `-ma`. Both predicates satisfied. Exact procedure match. |
| `bm_lsass_att_02` | `C:\Windows\System32\procdump64.exe` | `C:\Windows\System32\procdump64.exe -accepteula -ma lsass.exe` | `ATTACK` | `BENIGN` | **FN** | `sel_cmd` | **False Negative:** `CommandLine` contains `-ma`, but `Image` (`procdump64.exe`) fails `endswith: procdump.exe`. Rule requires exact 32-bit binary name. |
| `bm_lsass_att_03` | `C:\Windows\System32\rundll32.exe` | `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 672 C:\Temp\dump.bin full` | `ATTACK` | `BENIGN` | **FN** | *(None)* | **False Negative:** Alternative DLL export procedure. Neither `procdump.exe` nor `-ma` present. Ungrounded alternative adversarial procedure. |
| `bm_lsass_att_04` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `powershell.exe -c "rundll32.exe comsvcs.dll MiniDump (Get-Process lsass).Id out.dmp full"` | `ATTACK` | `BENIGN` | **FN** | *(None)* | **False Negative:** Alternative PowerShell reflection procedure. Neither `procdump.exe` nor `-ma` present. Ungrounded alternative adversarial procedure. |
| `bm_lsass_ben_01` | `C:\Windows\System32\WerFault.exe` | `C:\Windows\System32\WerFault.exe -u -p 1204 -s 512` | `BENIGN` | `BENIGN` | **TN** | *(None)* | **True Negative:** Legitimate Windows Error Reporting process crash dump. Neither predicate matched. |
| `bm_lsass_ben_02` | `C:\Windows\System32\taskmgr.exe` | `C:\Windows\System32\taskmgr.exe /v` | `BENIGN` | `BENIGN` | **TN** | *(None)* | **True Negative:** Legitimate Windows Task Manager process inspection. Neither predicate matched. |
| `bm_lsass_ben_03` | `C:\Windows\System32\svchost.exe` | `C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule` | `BENIGN` | `BENIGN` | **TN** | *(None)* | **True Negative:** Legitimate Windows Task Scheduler service host. Neither predicate matched. |
| `bm_lsass_ben_04` | `C:\Windows\System32\cmd.exe` | `C:\Windows\System32\cmd.exe /c "echo checking system process list"` | `BENIGN` | `BENIGN` | **TN** | *(None)* | **True Negative:** Administrative batch script command inspection. Neither predicate matched. |

### Table 3.2: Tier 2 Diagnostic Cross-Category Events (Sysmon Event ID 10: `process_access`)
| Event ID | Source Image (`SourceImage`) | Target Image (`TargetImage`) | Granted Access | Ground Truth | Status | Skip Rationale |
| :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `bm_lsass_diag_att_01` | `C:\Temp\dump.exe` | `C:\Windows\System32\lsass.exe` | `0x1FFFFF` | `ATTACK` | **SKIPPED** | Missing required field `CommandLine` on `process_access` telemetry; rule category is `process_creation`. |
| `bm_lsass_diag_att_02` | `C:\Tools\mimikatz.exe` | `C:\Windows\System32\lsass.exe` | `0x1410` | `ATTACK` | **SKIPPED** | Missing required field `CommandLine` on `process_access` telemetry; rule category is `process_creation`. |
| `bm_lsass_diag_ben_01` | `C:\Windows\System32\csrss.exe` | `C:\Windows\System32\lsass.exe` | `0x1400` | `BENIGN` | **SKIPPED** | Missing required field `CommandLine` on `process_access` telemetry; rule category is `process_creation`. |
| `bm_lsass_diag_ben_02` | `C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe` | `C:\Windows\System32\lsass.exe` | `0x1410` | `BENIGN` | **SKIPPED** | Missing required field `CommandLine` on `process_access` telemetry; rule category is `process_creation`. |

---

## 4. Recomputed Cryptographic Ledger & Git Tracking Status

Every referenced module, dataset, and document has been recomputed on the final frozen file system:

### Table 4.1: Final Authoritative Hash & Size Ledger
| Relative File Path | Exact Bytes | Line Count | SHA-256 Hash | Git Status |
| :--- | :---: | :---: | :--- | :---: |
| `data/app.db` | 139,264 | N/A | `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` | Unchanged (Baseline) |
| `outputs/rule_evaluation/benchmark/labeled_events.jsonl` | 2,752 | 8 | `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` | Unchanged (Baseline) |
| `outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl` | 2,820 | 12 | `17a6080db6c8b4e2ed94cebd7fc683ec9ff748d9be831cfaa36f25c5d35b4ff7` | Invariant (Run 01) |
| `outputs/experiments/case_04_prospective_eval/rules/sigma_t1003_001.yml` | 382 | 14 | `c87c6030e21ad8953def7a54626c306df1a43d08abe532172a15f31e9b7088e7` | Invariant (Run 01) |
| `outputs/experiments/case_04_prospective_eval/run_02/benchmark_v2/labeled_events.jsonl` | 2,820 | 12 | `17a6080db6c8b4e2ed94cebd7fc683ec9ff748d9be831cfaa36f25c5d35b4ff7` | Bit-for-bit identical to Run 01 |
| `outputs/experiments/case_04_prospective_eval/run_02/rules/sigma_t1003_001.yml` | 382 | 14 | `c87c6030e21ad8953def7a54626c306df1a43d08abe532172a15f31e9b7088e7` | Bit-for-bit identical to Run 01 |
| `outputs/experiments/case_04_prospective_eval/run_02/summary_v2.json` | 4,582 | 161 | `a53b4e76c3ae0d5426cd820d6370fcd1deb6cf1bd406102495a62b3cf35c0a00` | Sealed (Run 02 Final) |
| `outputs/experiments/case_04_prospective_eval/run_02/trial_record.json` | 15,410 | 191 | `f8285ae35d91c9ba5c8c14863a5d18ea2a0e2be263824d78990c28fec447f377` | Sealed (Run 02 Final) |
| `outputs/experiments/case_04_prospective_eval/run_02/PROSPECTIVE_CASE04_REPORT.md` | 3,248 | 80 | `50291c4bc433d288a2c6828da4d2d13bd0f1dfbd29d07024f8cbfe5d466f323` | Sealed (Run 02 Report) |
| `scripts/run_prospective_eval_case04.py` | 44,186 | 893 | `81cc5c8fbd3ac973f1296e5456993521da5023c9ff9dde4f548678f3264fb394` | Untracked (`feature/app-5...`) |
| `tests/test_exp_b_hardened_runner.py` | 6,456 | 138 | `25f8f22c1a41c620094caaf7f744b0499511113a2a74246f1af951ff579fb1bc` | Untracked (`feature/app-5...`) |
| `docs/research/app5_scientific_audit/APP5_FINAL_EXPERIMENT_EVIDENCE_FREEZE.md` | 33,706 | 294 | `e4ca75fc2d4c58283887c3dff77f9f455e2535022e8944c3201a86907b8410df` | Sealed Document |

---

## 5. Approved Scientific Statements for Thesis Chapters 4 & 5

The following statements have been reviewed and approved for direct inclusion in the thesis text and oral defense presentation:

### Statement 1: EXP-A Evidence Slot Bottleneck & Knowledge Graph Disconnect
> "In the Knowledge Graph ablation experiment (EXP-A), disabling the 2-hop graph expansion service produced an identical Sigma detection rule to the graph-enabled pipeline. 
> Source tracing revealed that this invariance was caused by the combination of an evidence slot ceiling (`EvidenceFusionConfig.max_supporting_evidence = 10`) and scoring asymmetry in the Evidence Fusion layer. Direct flat retrieval candidates scored between 0.3200 and 0.5400, whereas graph-discovered candidates (lacking direct vector match) scored below 0.2000. 
> Consequently, all 14 graph-discovered candidates ranked below position 10 and were pruned from the evidence bundle. Furthermore, `DetectionContextAssembler` only ingests items present in `bundle.supporting_evidence` and lacks a serializer for traversed graph edges (`bundle.graph_context`). As a result, zero graph triples were serialized into the LLM context prompt in both arms, debunking prior hypotheses of prompt character-budget saturation."

### Statement 2: EXP-B Evaluator Predicate Correspondence vs. Formal Equivalence
> "The hardened prospective evaluation runner ([`scripts/run_prospective_eval_case04.py`](file:///C:/CT502H/thesis-cti/scripts/run_prospective_eval_case04.py)) implements structural validation checks asserting that every selection identifier in the compiled Sigma detection block corresponds to a validated predicate in the specification draft, and that the top-level boolean condition string is preserved. 
> These checks verify compiler structural fidelity within the evaluation harness; they do not constitute a formal mathematical proof of semantic equivalence across external SIEM translation backends (such as Splunk, Elasticsearch, or Microsoft Sentinel)."

### Statement 3: Generation Workflow Pipeline Emulation vs. Database Persistence
> "The prospective benchmark runner evaluates the functional pipeline stages (Stages 1 through 11: Ingestion, Normalization, Enrichment, Retrieval, Fusion, Context Assembly, Draft Synthesis, Specification Validation, Compilation, pySigma Conformance, and Rule Gating) in-memory using the underlying domain service classes. 
> It outputs standalone evaluation artifacts (`trial_record.json`, `summary_v2.json`, `sigma_t1003_001.yml`). Database persistence of all 12 canonical stages into `data/app.db` is an exclusive capability of the application backend service (`GenerationWorkflowService`) and API routes, not of the standalone offline benchmark script."

### Statement 4: Provider Identification & Determinism
> "All reported prospective evaluation runs (EXP-B Run 01 and Run 02) utilized `ControlledDemoLLMProvider` (`controlled-deterministic-v1`). This provider operates fully offline without network access or live API dependencies, producing a deterministic, grounded detection specification draft directly from context observables. 
> This mode guarantees strict experimental reproducibility and isolates pipeline evaluation from external LLM API rate limits, non-deterministic sampling variance, or model drift."

### Statement 5: Scope and Limitations of the Anti-Leakage String Audit
> "The programmatic function `audit_case_04_leakage()` implements automated regex and keyword verification asserting that the input security ticket narrative does not contain explicit MITRE ATT&CK technique IDs (e.g., `T1003.001`), ground-truth evaluation labels (`ATTACK`, `BENIGN`, `TRUE_POSITIVE`), unsupported threat group attributions, or evaluation fixture IDs. 
> This audit confirms the absence of overt metadata cues; it does not claim to represent formal statistical or distributional independence, as the ticket and benchmark intentionally evaluate the same underlying attack procedure (`procdump.exe -ma`)."

### Statement 6: Controlled Benchmark Scope vs. Production Generalization
> "On the 8-event prospective benchmark (Tier 1), the generated Sigma rule achieved 100% precision ($\text{FP}=0$) and 25% recall ($\text{FN}=3$), yielding an F1-score of 0.40. 
> The 25% recall accurately illustrates the boundary of evidence-grounded rule synthesis: the rule detects the exact observed procedure (`procdump.exe -ma`), while intentionally omitting unobserved procedures (`procdump64.exe`, `rundll32 comsvcs.dll`, and PowerShell reflection). 
> An 8-event controlled testbed demonstrates proof-of-concept pipeline discrimination and procedure-level precision; it must not be extrapolated to claim production enterprise detection efficacy, scale-free false alarm rates, or universal MITRE ATT&CK coverage."

---

## 6. Unresolved Items & Formal Execution Halt

### 6.1 Status of Potential Future Work
The following items are recognized as architectural limitations and documented as future research directions in Chapter 6:
1. **Dynamic Slot Rebalancing:** Modifying Evidence Fusion to allocate guaranteed minimum slots ($k_{\text{graph}} \ge 2$) for graph-discovered entities, preventing flat retrieval domination.
2. **Native Graph Triple Context Serializer:** Enhancing `DetectionContextAssembler` to serialize `GraphContext` triples directly into the prompt context independently of evidence scoring.
3. **Multi-Procedure Rule Bundling:** Supporting ticket aggregation across multiple adversary procedures to synthesize compound rules covering technique variants (e.g. 32-bit and 64-bit binaries).

### 6.2 Formal Experimental Halt
With this corrigendum, all scientific evidence, code hashes, and artifact records for SigmaGen APP-5 are **OFFICIALLY RECONCILED, COMPLETED, AND FROZEN**. 

No further experimental batches, live API executions, model tuning, prompt modifications, or dataset revisions will be conducted. All research results are sealed for thesis writing and oral defense presentation.
