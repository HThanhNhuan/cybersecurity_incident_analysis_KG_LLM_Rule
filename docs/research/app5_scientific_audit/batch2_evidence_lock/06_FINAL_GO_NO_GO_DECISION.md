# SIGMAGEN — APP-5 BATCH 2: DELIVERABLE 6
# FINAL EXPERIMENTAL GO / NO-GO READINESS DECISION & EXECUTION ROADMAP

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Audit Phase:** APP-5 Batch 2 (Experimental Evidence Lock & P0 Readiness)  
**Readiness Decision Date:** `2026-11-15T10:12:30+07:00`  
**Target Defense Date:** December 12, 2026  

---

## 1. EXECUTIVE DECISION SUMMARY

Following a comprehensive, read-only audit of the codebase, frozen empirical artifacts, harness scripts, and mathematical properties of the generation pipeline, the formal execution decisions for the two essential **P0** experiments are established below:

| Experiment ID | Experiment Name | Formal Readiness Verdict | Immediate Action for Batch 2 | Next Step (Batch 3) |
| :--- | :--- | :---: | :---: | :---: |
| **EXP-A** | A0 (KG-Assisted) vs. A1 (No-KG) Causal Ablation | **`READY_WITH_LIMITATIONS`** | **LOCK & DO NOT EXECUTE** | Execute verified offline script `scripts/run_no_kg_ablation_experiment.py` |
| **EXP-B** | Out-of-Sample Threat Detection (`T1003.001`) | **`READY_WITH_LIMITATIONS`** | **LOCK & DO NOT EXECUTE** | Implement dedicated runner `scripts/run_prospective_eval_case04.py` and execute |

---

## 2. DETAILED AUDIT & READINESS ANALYSIS: EXPERIMENT EXP-A

### 2.1 Formal Verdict: **`READY_WITH_LIMITATIONS`**

### 2.2 Detailed Rationale & Readiness Strengths:
1. **Fully Hardened Offline Harness:** `scripts/run_no_kg_ablation_experiment.py` is completely implemented and previously verified via `outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/` with 12/12 engineering checks marked **PASS**.
2. **Network Isolation Guard:** Outbound sockets are intercepted via `enforce_network_isolation()`, guaranteeing zero egress or inadvertent external API billing.
3. **True Timeout & Cancellation:** Execution utilizes asynchronous cooperative cancellation tokens, terminating step hangs at 120s and pipeline timeouts at 600s with state mutation locks.
4. **Database Safety:** The script operates purely in-memory and outputs only to temporary test folders, leaving `data/app.db` completely unmutated (verified invariant SHA-256: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec`).

### 2.3 Documented Scientific Limitations:
- **Null Hypothesis Outcome ($H_0: \Delta = 0.0000$):** As mathematically proved in `03_EXP_A_EXECUTION_READINESS.md`:
  - 40 graph edges are traversed in Arm A0, but 0 prompt triples are serialized due to character budget (12,000 chars) saturation by flat candidates.
  - Linear fusion weights re-normalize proportionally by $\frac{4}{3}$, preserving candidate rank ordering 100%.
  - Both arms produce identical detection specifications and bit-for-bit identical compiled Sigma YAML.
- **Scientific Consequence:** Running EXP-A will provide engineering proof of architectural safety and confirm that Knowledge Graph context is redundant under default token allocations, but it will **not** demonstrate an empirical bump in detection recall.

### 2.4 Execution Parameters:
- **CLI Command:**
  ```bash
  python scripts/run_no_kg_ablation_experiment.py
  ```
- **Estimated Resource Requirements:**
  - Runtime: ~15 to 25 seconds.
  - RAM Usage: ~450 MB peak.
  - Disk Space: < 10 MB in `outputs/experiments/no_kg_ablation/run_01/`.
  - Network Egress: 0 bytes (blocked).
- **Expected Artifacts:**
  - `outputs/experiments/no_kg_ablation/run_01/ablation_summary.json`
  - `outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A0_KG.json`
  - `outputs/experiments/no_kg_ablation/run_01/trial_TICKET-SMOKE-PS-001_A1_NO_KG.json`
  - `outputs/experiments/no_kg_ablation/run_01/NO_KG_ABLATION_REPORT.md`
- **Rollback & Integrity Protections:**
  - Output is constrained to a new timestamped subfolder under `outputs/experiments/no_kg_ablation/`.
  - In case of interruption, deleting the subfolder restores clean state without touching production or historical files.

---

## 3. DETAILED AUDIT & READINESS ANALYSIS: EXPERIMENT EXP-B

### 3.1 Formal Verdict: **`READY_WITH_LIMITATIONS`**

### 3.2 Detailed Rationale & Readiness Strengths:
1. **Clean Technique Selection:** Evaluates MITRE ATT&CK `T1003.001` (OS Credential Dumping: LSASS Memory), which is 100% unobserved during all previous prompt engineering, few-shot demonstration design, validator rule tuning, and compiler template creation.
2. **Authoritative Test Fixture:** Established an 8-event ground-truth fixture comprising 4 positive attack controls (Atomic Red Team procedures) and 4 negative benign controls (legitimate Windows subsystem activities: `csrss.exe`, `MsMpEng.exe`, `WerFault.exe`, `svchost.exe`).
3. **Strict Physical Benchmark Isolation:** The fixture will be written to `outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl`, keeping the frozen historical benchmark (`outputs/rule_evaluation/benchmark/labeled_events.jsonl`, SHA-256: `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7`) completely untouched.
4. **Methodological Independence:** Formally classified as `PROSPECTIVE_CONTROLLED_EVALUATION` to avoid misleading claims of an external double-blind study.

### 3.3 Documented Scientific Limitations:
- **Runner Script Requirement:** A dedicated CLI runner script (`scripts/run_prospective_eval_case04.py`) must be authored in Batch 3 to instantiate `TICKET-EVAL-004`, execute the 12 pipeline stages, compile the rule, and replay the 8 test events.
- **Provider Sensitivity:** If run in live LLM mode, it requires active Gemini API quota and is susceptible to HTTP 429 quota exhaustion; if run in controlled mode, it tests pipeline mechanical traversal only.
- **Unconstrained Outcome Acceptance:** If the generated rule achieves low recall or high false positives, this must be accepted as an authentic measurement of out-of-sample generalization limits, not modified post-hoc.

### 3.4 Execution Parameters (For Batch 3):
- **CLI Commands:**
  - *Controlled Mode (Deterministic Mock Pipeline Check):*
    ```bash
    python scripts/run_prospective_eval_case04.py --mode controlled
    ```
  - *Live LLM Mode (Generative Evaluation with Gemini):*
    ```bash
    python scripts/run_prospective_eval_case04.py --mode live --provider gemini-1.5-pro --temperature 0.0
    ```
- **Estimated Resource Requirements:**
  - Runtime: ~20 seconds (controlled mode); ~45–60 seconds (live mode).
  - RAM Usage: ~600 MB peak.
  - Disk Space: < 5 MB in `outputs/experiments/case_04_prospective_eval/`.
  - Network Egress: 0 bytes (controlled) or ~50 KB HTTP payload (live).
- **Expected Artifacts:**
  - `outputs/experiments/case_04_prospective_eval/summary_v2.json`
  - `outputs/experiments/case_04_prospective_eval/trial_record.json`
  - `outputs/experiments/case_04_prospective_eval/benchmark_v2/labeled_events.jsonl`
  - `outputs/experiments/case_04_prospective_eval/rules/sigma_t1003_001.yml`
- **Rollback & Integrity Protections:**
  - All outputs contained in `outputs/experiments/case_04_prospective_eval/`.
  - Historical benchmarks and `data/app.db` locked with read-only assertions.

---

## 4. INTEGRITY ASSERTION & FINAL STANDING INSTRUCTION

### Integrity Verification Check:
Prior to concluding APP-5 Batch 2, the production database and frozen benchmarks were verified invariant:
- `data/app.db` SHA-256: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` (**UNMUTATED**)
- `outputs/rule_evaluation/benchmark/labeled_events.jsonl` SHA-256: `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` (**UNMUTATED**)
- `outputs/rule_evaluation/evidence_cards/case_01_powershell_encoded.json` SHA-256: `04bf21d8973ac86162ad3ba275ffe7a14603b74d23d6d85b36aa238c95a12724` (**UNMUTATED**)

### Final Standing Instruction:
> [!IMPORTANT]
> **Strict Operational Halt:**  
> All 6 requested deliverable documents for **APP-5 Batch 2** have been authored, verified against source code, and saved under `docs/research/app5_scientific_audit/batch2_evidence_lock/`.  
> In accordance with the prompt's mandatory constraints:
> - Zero application code changes were made.
> - Zero live external LLM calls were executed.
> - Zero experimental runs were initiated.
> - Zero database writes occurred.
> - Do not start APP-5 Batch 3 automatically.
> 
> **SigmaGen APP-5 Batch 2 is COMPLETE. Work is stopped.**
