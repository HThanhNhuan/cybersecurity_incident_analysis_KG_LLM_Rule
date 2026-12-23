# SIGMAGEN — APP-5 BATCH 3A: DELIVERABLE 5
# FINAL EXECUTION AUTHORIZATION MATRIX & PREFLIGHT SAFETY GATE

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Phase:** APP-5 Batch 3A (Experimental Protocol Correction & Execution Gate)  
**Authorization Date:** `2026-11-15T10:26:30+07:00`  
**Target Defense Date:** December 12, 2026  

---

## 1. PREFLIGHT SAFETY & REPOSITORY FREEZE AUDIT

Before authorizing any experimental execution, a strict verification of repository state, cryptographic baselines, and execution boundaries was performed:

| Preflight Dimension | Recorded Status | Verification Evidence & Checksum | Action / Constraint |
| :--- | :---: | :--- | :--- |
| **Git Commit Revision** | `3afef97b2130...` | `3afef97b21304bdb9478dec7f29abaec42811894` | Recorded baseline commit |
| **Git Working-Tree Status** | **DIRTY / MODIFIED** | Uncommitted modifications in `backend/api/`, `backend/application/`, `frontend/src/` | **Verified: Working tree is NOT clean.** A clean tree must not be declared. |
| **Production Database** | **INVARIANT** | `data/app.db` SHA-256: `10555ae76997e10866a22c0413d2fb7f4fa142bf5986a81e17c090a0ad9965ec` | Strictly locked; read-only |
| **Historical Benchmark** | **INVARIANT** | `labeled_events.jsonl` SHA-256: `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7` | Exactly 15 events locked; read-only |
| **Case 01 Seed Dossier** | **INVARIANT** | `case_01_powershell_encoded.json` SHA-256: `04bf21d8973ac86162ad3ba275ffe7a14603b74d23d6d85b36aa238c95a12724` | Read-only |
| **Knowledge Graph v1** | **INVARIANT** | `kg_v1_nodes.jsonl` SHA-256: `375a3e6473f773aca2fef7b8469d357ebfa51f3e7e7402c935a82003b724014b` | Read-only |
| **Grounding Validator** | **INVARIANT** | `detection_spec_validator.py` SHA-256: `f3e60d7a07cb6338a74bd5051d1101c8fcdffaded81ee375c95fadedee8ee4cf` | Version 1.0 Locked |
| **AST Sigma Compiler** | **INVARIANT** | `sigma_compiler.py` SHA-256: `e4842516b3084d5ff615a958882b5fc481da18cb36bab2525e3edcfd1adfbcf4` | Version 1.0 Locked |
| **Evidence Fusion Service** | **INVARIANT** | `evidence_fusion_service.py` SHA-256: `469789da4ce5e34707bad2656d88ec970d9dd673a7b91f66464f7dff816502eb` | Phase EF-1 Locked |
| **Fusion Config** | **INVARIANT** | `fusion_config.py` SHA-256: `20997853e1ca879469dce96bf5f950a7b8c0836a0d5b2f4b5670d5846ff3acb4` | Weights locked: $[0.40, 0.25, 0.20, 0.15]$ |
| **Ablation Harness Script** | **INVARIANT** | `run_no_kg_ablation_experiment.py` SHA-256: `8e1fba2e5ce18f003492711a6643f0de96988a463a8fe6e058a25a297bc2bb90` | 12/12 check suite locked |
| **Anti-Leakage Guard** | **ENFORCED** | `EvidenceFusionService` lines 397–408: filters out any role `benchmark_ground_truth` | Quarantines evaluation events |
| **Socket Interception** | **ENFORCED** | `enforce_network_isolation()` intercepts socket connects | Blocks outbound HTTP egress in mock mode |

---

## 2. FINAL EXPERIMENTAL AUTHORIZATION MATRIX

| Experiment ID | Candidate Name | Authorization Decision | Required Input Checkpoint | Output Namespace Isolation | Authorized CLI Command | Pre-Execution Validation Predicate |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **EXP-A** | Causal A0 (KG-Assisted) vs. A1 (No-KG) Ablation | **`READY_WITH_LIMITATIONS`** | `TICKET-SMOKE-PS-001` or seed incident ticket; Shared hybrid candidate pool ($N = 50$). | `outputs/experiments/no_kg_ablation/run_01/` | `python scripts/run_no_kg_ablation_experiment.py` | Asserts: `data/app.db` unchanged; socket blocked; 12/12 checks PASS; records `confusion_matrix: null` if unexecuted; accepts null rule delta ($\Delta = 0.0000$). |
| **EXP-B** | Out-of-Sample Detection Benchmark (`T1003.001`) | **`READY_WITH_LIMITATIONS`** | `TICKET-EVAL-004` (threat group: `null`); Tier 1 Homogeneous fixture (8 `process_creation` events). | `outputs/experiments/case_04_prospective_eval/` | *Controlled Mode:*<br>`python scripts/run_prospective_eval_case04.py --mode controlled`<br><br>*Live Mode:*<br>`python scripts/run_prospective_eval_case04.py --mode live --provider gemini-3.6-flash --temperature 0.0` | Asserts: Dedicated `benchmark_v2` directory; zero append to historical `labeled_events.jsonl`; single-category logsource compliance; reports authentic $P, R, F_1$. |

---

## 3. DETAILED AUTHORIZATION RATIONALE

### 3.1 Experiment EXP-A: `READY_WITH_LIMITATIONS`
- **Why It Is Authorized (`READY`):**
  - The harness code is completely written, tested, and hardened in `scripts/run_no_kg_ablation_experiment.py`.
  - Offline deterministic execution has been proven to execute without network egress, thread deadlocks, or state mutation bugs (12/12 PASS).
  - Production database and historical benchmark files cannot be modified by the script.
- **Why It Has `LIMITATIONS`:**
  - The experiment will mathematically confirm a null hypothesis ($H_0: \Delta = 0.0000$).
  - Prompt token budget saturation (12,000 chars) prevents graph triples from reaching the prompt context (0 prompt triples).
  - Proportional weight normalization ($\alpha = \frac{4}{3}$) preserves candidate rank 100%.
  - It must **not** be claimed that EXP-A measures a detection accuracy boost from the Knowledge Graph.

### 3.2 Experiment EXP-B: `READY_WITH_LIMITATIONS`
- **Why It Is Authorized (`READY`):**
  - The threat technique `T1003.001` was strictly excluded from compiler heuristic design and prompt engineering.
  - The telemetry benchmark has been cleanly partitioned: Tier 1 evaluates 8 homogeneous `process_creation` events, eliminating the category conflict with Sysmon Event ID 10.
  - Unsupported threat actor attribution (`APT-29 / UNC2452`) has been purged from the ticket.
  - The benchmark is physically isolated into `outputs/experiments/case_04_prospective_eval/benchmark_v2/`.
- **Why It Has `LIMITATIONS`:**
  - A dedicated runner script (`scripts/run_prospective_eval_case04.py`) must be authored in Batch 3B before execution.
  - If executed in live mode, it requires active API quota for `gemini-3.6-flash` and must halt cleanly on HTTP 429.
  - Formally classified as `PROSPECTIVE_CONTROLLED_EVALUATION`. Methodological acceptance is based on execution completeness, not predetermined recall.

---

## 4. FINAL STANDING INSTRUCTION: BATCH 3A OPERATIONAL HALT

> [!IMPORTANT]
> **Operational Halt Notice:**  
> All requirements for **APP-5 Batch 3A** have been fulfilled:
> 1. The live LLM model identity has been verified as `gemini-3.6-flash`.
> 2. The fusion mathematics, weights ($0.40, 0.25, 0.20, 0.15$), and invariance conditions have been audited and proved.
> 3. The benchmark counts have been reconciled to the exact 15 physical events and 15 evaluated pairs.
> 4. The single-category telemetry limitation has been resolved via a two-tier benchmark.
> 5. Prior development exposure and threat attribution have been audited and corrected.
> 6. Repository working-tree status has been accurately recorded as DIRTY / MODIFIED.
> 7. All five corrected protocol documents have been authored under `docs/research/app5_scientific_audit/batch3a_protocol_gate/`.
> 
> **In strict adherence to project constraints:**
> - Zero application source code files were modified.
> - Zero external LLM calls were made.
> - Zero experimental runs were initiated.
> - Zero database writes occurred.
> - Batch 3B is NOT started automatically.
> 
> **SigmaGen APP-5 Batch 3A is COMPLETE. Work is stopped.**
