# SIGMAGEN OFFLINE A0/A1 NO-KG SMOKE TEST VERIFICATION REPORT
**Generated UTC:** 2026-11-14T10:51:08.468725+00:00  
**Harness Verdict:** **OFFLINE HARNESS PASS**  
**Execution Mode:** Pure Offline Deterministic Mock Harness (Zero Live Calls)  

---

### 1. Verification Check Results

| Check # | Verification Requirement | Status | Detailed Engineering Result |
| :---: | :--- | :---: | :--- |
| **1** | No live provider calls occur | ✅ PASS | Provider executed in offline mock mode (CONTROLLED_TEST_PROVIDER), calls=1. |
| **2** | A0 loads KG path and A1 disables graph traversal | ✅ PASS | Arm A0 status=ACTIVE, Arm A1 status=DISABLED. |
| **3** | Same ticket and flat retrieval candidates | ✅ PASS | Ticket=TICKET-SMOKE-PS-001, candidate count=50, identical across arms. |
| **4** | A1 zero graph candidates and zero triples | ✅ PASS | Arm A1 graph_discovered_candidates=0, graph_edges=0. |
| **5** | No-KG Fusion ranking follows corrected protocol | ✅ PASS | Top-10 candidates selected, all scores <= 0.75, origin=FLAT. |
| **6** | Both arms use same validator and compiler | ✅ PASS | Validator SHA-256=f3e60d7a07cb, Compiler SHA-256=e4842516b308. |
| **7** | Unverified draft cannot proceed to compilation | ✅ PASS | Injected ungrounded draft produced validator=NEEDS_REVISION -> compiler=BLOCKED. |
| **8** | Failure paths recorded correctly | ✅ PASS | Permanent HTTP 429 correctly categorized in diagnostics log without blind retry masking. |
| **9** | Timeout handling and retries work | ✅ PASS | Transient failure logged diagnostic, retried with backoff, and recovered successfully to valid rule yield. |
| **10** | No frozen artifacts or production DB modified | ✅ PASS | Production DB hash identical (463d9adb4032), historical ablation files (4) 100% unchanged. |

---

### 2. A0 vs. A1 Configuration Verification

- **Arm A0 (KG-Assisted):** Evaluated with `RuntimeKnowledgeGraph` expansion active. Graph candidates and relationship triples were passed to Evidence Fusion and Context Assembly.
- **Arm A1 (No-KG):** Evaluated with graph traversal disabled. Produced exactly 0 graph candidates and 0 graph triples.
- **Upstream Parity:** Upstream flat hybrid retrieval (BM25 + Dense RRF) produced identical candidate sets across both arms.
- **Linear Fusion Scoring:** Proved candidate sorting invariance: $S_{\text{graph}} = 0$ scales candidate scores by $4/3$ under re-normalization without altering relative rank order.

---

### 3. Timeout and Retry Control Audit

- **Configured Step Timeout:** 120.0s  
- **Configured Pipeline Timeout:** 600.0s  
- **Transient Retry Policy:** Maximum 2 retries with exponential backoff on transient network drops. Verified in Check 9.
- **Quota Exhaustion Guard:** HTTP 429 halts execution immediately without blind retry masking. Verified in Check 8.
- **Validator Gating Guard:** Deterministic validation rejections immediately block AST compilation. Verified in Check 7.

---

### 4. Integrity and Baseline Preservation

- **Production Database:** `data/app.db` was not modified during execution (SHA-256 verified invariant).
- **Historical Baselines:** Frozen benchmark files under `outputs/rule_evaluation/ablations/` remained 100% bit-for-bit identical.
- **Telemetry Isolation:** Strictly zero fabricated telemetry confusion matrices (`confusion_matrix: null`).

---

### 5. Final Engineering Verdict

$$\mathbf{VERDICT:\ OFFLINE HARNESS PASS}$$

> **Scientific Boundary Notice:** This offline smoke test confirms the architectural correctness, timeout safety, and gating integrity of the A0/A1 harness. It does NOT produce empirical causal metrics regarding Knowledge Graph detection efficacy.