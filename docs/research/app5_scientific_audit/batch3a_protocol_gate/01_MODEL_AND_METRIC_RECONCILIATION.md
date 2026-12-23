# SIGMAGEN — APP-5 BATCH 3A: DELIVERABLE 1
# MODEL AND METRIC RECONCILIATION: EXP-06, BENCHMARK COUNTS, AND HARNESS CHECKS

**Repository:** `C:\CT502H\thesis-cti`  
**Official Thesis Title:** *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Phase:** APP-5 Batch 3A (Experimental Protocol Correction & Execution Gate)  
**Verification Date:** `2026-11-15T10:24:00+07:00`  
**Integrity Purpose:** Authoritative reconciliation of model identifiers, benchmark event counts, and harness check numbers directly against original repository records.

---

## 1. RECONCILIATION OF LIVE LLM MODEL IDENTIFIER (EXP-06)

### 1.1 The Conflicting Mentions
During APP-5 Batch 2, conflicting mentions of external LLM models appeared across documentation:
- Earlier audit reports and primary output artifacts cited: **`gemini-3.6-flash`**.
- Batch 2 Deliverables 04 and 06 casually suggested: **`gemini-1.5-pro`**.
- Archived smoke test pilots in `outputs/llm_stability_smoke/` cited: **`gpt-4o`**.

### 1.2 Inspection of Original Artifact Records
Direct physical inspection of original empirical files in `outputs/llm_stability_gemini_final/` was conducted:

1. **Summary Manifest:**
   - **File Path:** `outputs/llm_stability_gemini_final/llm_stability_summary.json`
   - **File Size:** 14,516 bytes
   - **SHA-256 Checksum:** `df03128bbc1c7b031f115410eba7ae0d0d3af4adf8062afca9d68a5fe8e92f66`
   - **Recorded Fields:**
     ```json
     {
       "experiment_id": "exp_stability_1794628452",
       "execution_timestamp": "2026-11-14T04:02:07.755872+00:00",
       "provider_mode": "EXTERNAL_LIVE_PROVIDER",
       "provider_class": "GeminiProvider",
       "model_identifier": "gemini-3.6-flash",
       "sampling_setting": "temperature=0.0",
       "structured_output_mode": "JSON-mode generation with local Pydantic schema validation",
       "total_attempted_calls": 15,
       "successful_provider_responses": 9,
       "failed_api_calls": 6,
       "schema_valid_model_responses": 9,
       "overall_verification_pass_rate": 0.1111
     }
     ```

2. **Per-Trial CSV Log:**
   - **File Path:** `outputs/llm_stability_gemini_final/llm_stability_trials.csv`
   - **File Size:** 17,386 bytes
   - **SHA-256 Checksum:** `a7ff2f0fc1ad339147c36ab7554126fc3b771306ac2125ec9036d38db8319c9c`
   - **Recorded Fieldnames:** `['experiment_id', 'trial_id', 'ticket_id', 'repetition_index', 'model_identifier', 'provider_mode', 'started_at', 'context_fingerprint', 'provider_call_status', 'structured_output_status', 'validation_status', 'validator_status', 'latency_ms', 'validated_confidence', 'error_categories', 'error_count', 'validation_messages', 'input_tokens', 'output_tokens', 'total_tokens', 'generation_error']`
   - **Trial Inspection:** All 15 rows (Row 0 through Row 14) explicitly record `model_identifier = "gemini-3.6-flash"`. Zero rows record `gemini-1.5-pro`.

3. **Archived Pilot Comparison:**
   - `outputs/llm_stability_smoke/llm_stability_summary.json` (SHA-256: `9454848d795b86300971b764b4cbb115bbf0cb2d69f0b1a03f444857b653f5cf`): Evaluated `gpt-4o` via `OpenAIResponsesProvider` during early harness prototyping.
   - `outputs/llm_stability_gemini_smoke/llm_stability_summary.json`: Evaluated `gemini-3.6-flash` via `GeminiProvider`.

### 1.3 Authoritative Model Reconciliation
| Dimension | Verified Empirical Baseline (EXP-06) | Unverified Batch 2 Text Mention | Historical Smoke Test Pilot |
| :--- | :---: | :---: | :---: |
| **Model Identifier** | **`gemini-3.6-flash`** | `gemini-1.5-pro` | `gpt-4o` |
| **Provider Class** | `GeminiProvider` | Unspecified | `OpenAIResponsesProvider` |
| **Execution Date** | `2026-11-14T04:02:07Z` | N/A (Theoretical) | `2026-11-14T00:15:00Z` |
| **Artifact Status** | **Authoritative Empirical Output** | Textual Speculation | Pilot Prototype |
| **Empirical Calls** | 15 total calls (9 completed, 6 errors) | 0 calls executed | 3 test calls |
| **Sampling Mode** | `temperature=0.0` | N/A | `temperature=0.0` |
| **Reconciliation Verdict** | **AUTHORITATIVE TRUTH** | **REJECTED AS SPECULATION** | **ARCHIVED PILOT ONLY** |

> [!IMPORTANT]
> **Resolution:** The live LLM experiment EXP-06 was executed exclusively against **`gemini-3.6-flash`**.  
> The mention of `gemini-1.5-pro` in Batch 2 was an unverified forward-looking proposal. It must never be presented as an executed experiment. If future live experiments are run, they must explicitly state which model is targeted.

---

## 2. RECONCILIATION OF BENCHMARK EVENT COUNTS (EXP-07)

### 2.1 The Discrepancy: "24 Physical Events" vs. "15 Evaluated Pairs"
In Batch 2 Deliverables 03 and 04, the text stated:
> *"The historical benchmark file `outputs/rule_evaluation/benchmark/labeled_events.jsonl` contains 24 events..."*  
while EXP-07 summary recorded:  
> *"evaluated_event_rule_pair_count: 15"*.

### 2.2 Physical Inspection of `labeled_events.jsonl`
Direct line-by-line inspection of `outputs/rule_evaluation/benchmark/labeled_events.jsonl` (SHA-256: `b377afeac858cd9f1721ff5127be0015760bc7878eade1c022dfa241a7fdd3e7`) confirms:
- **Total physical lines:** **15 lines** (exactly 15 JSON objects).
- There are **not** 24 records in this file. The number 24 arose from an unverified theoretical calculation ($8 \text{ events} \times 3 \text{ cases} = 24$) that was accidentally copied into text without running `wc -l`.

### 2.3 Authoritative Event-to-Rule Mapping
Each event in `labeled_events.jsonl` defines `target_case_ids`, restricting evaluation strictly to the corresponding generated Sigma rule:

| Index | Benchmark Event ID | Ground Truth Label | Target Case ID | Attack Technique | Normalized Fields Evaluated | Evaluated Rule ID |
| :---: | :--- | :---: | :--- | :---: | :--- | :--- |
| **1** | `bm_ps_att_01` | **ATTACK** | `case_01_powershell_encoded` | `T1059.001` | `Image`, `CommandLine` | `LR-WIN-PS-001` (Rule 01) |
| **2** | `bm_ps_att_02` | **ATTACK** | `case_01_powershell_encoded` | `T1059.001` | `Image`, `CommandLine` | `LR-WIN-PS-001` (Rule 01) |
| **3** | `bm_ps_att_03` | **ATTACK** | `case_01_powershell_encoded` | `T1059.001` | `Image`, `CommandLine` | `LR-WIN-PS-001` (Rule 01) |
| **4** | `bm_ps_ben_01` | **BENIGN** | `case_01_powershell_encoded` | None | `Image`, `CommandLine` | `LR-WIN-PS-001` (Rule 01) |
| **5** | `bm_ps_ben_02` | **BENIGN** | `case_01_powershell_encoded` | None | `Image`, `CommandLine` | `LR-WIN-PS-001` (Rule 01) |
| **6** | `bm_ps_ben_03` | **BENIGN** | `case_01_powershell_encoded` | None | `Image`, `CommandLine` | `LR-WIN-PS-001` (Rule 01) |
| **7** | `bm_st_att_01` | **ATTACK** | `case_02_scheduled_task` | `T1053.005` | `Image`, `CommandLine` | `LR-WIN-ST-001` (Rule 02) |
| **8** | `bm_st_att_02` | **ATTACK** | `case_02_scheduled_task` | `T1053.005` | `Image`, `CommandLine` | `LR-WIN-ST-001` (Rule 02) |
| **9** | `bm_st_ben_01` | **BENIGN** | `case_02_scheduled_task` | None | `Image`, `CommandLine` | `LR-WIN-ST-001` (Rule 02) |
| **10** | `bm_st_ben_02` | **BENIGN** | `case_02_scheduled_task` | None | `Image`, `CommandLine` | `LR-WIN-ST-001` (Rule 02) |
| **11** | `bm_st_ben_03` | **BENIGN** | `case_02_scheduled_task` | None | `Image`, `CommandLine` | `LR-WIN-ST-001` (Rule 02) |
| **12** | `bm_c2_att_01` | **ATTACK** | `case_03_c2_network_connection` | `T1071.001` | `DestinationIp`, `DestinationPort`, `Protocol`, `InitiatingProcessFileName` | `LR-WIN-NET-001` (Rule 03) |
| **13** | `bm_c2_att_02` | **ATTACK** | `case_03_c2_network_connection` | `T1071.001` | `DestinationIp`, `DestinationPort`, `Protocol`, `InitiatingProcessFileName` | `LR-WIN-NET-001` (Rule 03) |
| **14** | `bm_c2_ben_01` | **BENIGN** | `case_03_c2_network_connection` | None | `DestinationIp`, `DestinationPort`, `Protocol`, `InitiatingProcessFileName` | `LR-WIN-NET-001` (Rule 03) |
| **15** | `bm_c2_ben_02` | **BENIGN** | `case_03_c2_network_connection` | None | `DestinationIp`, `DestinationPort`, `Protocol`, `InitiatingProcessFileName` | `LR-WIN-NET-001` (Rule 03) |

### 2.4 Reconciliation Summary
- **Case 01:** 3 Attack + 3 Benign = 6 events.
- **Case 02:** 2 Attack + 3 Benign = 5 events.
- **Case 03:** 2 Attack + 2 Benign = 4 events.
- **Total Physical Events:** $6 + 5 + 4 = \mathbf{15\text{ events}}$.
- **Total Attack Events:** $3 + 2 + 2 = \mathbf{7\text{ attack events}}$.
- **Total Benign Events:** $3 + 3 + 2 = \mathbf{8\text{ benign events}}$.
- **Evaluated Event-Rule Pairs:** Each event is matched exclusively against its targeted case rule $\implies \mathbf{15\text{ evaluated pairs}}$.

The physical benchmark count and the evaluated count match 100% ($15 \equiv 15$). The previous mention of 24 events was an artifact of unverified text propagation and is hereby corrected.

---

## 3. RECONCILIATION OF EXP-A / HARNESS CHECK COUNTS (11/11 VS. 12/12)

### 3.1 The Inconsistency
In `HARDENED_SMOKE_TEST_REPORT.md` and `hardened_smoke_test_summary.json`:
- The report table lists **12 verification checks** (numbered 1 through 12), all with status `PASS`.
- However, in `scripts/run_no_kg_ablation_experiment.py`, the docstring states:
  `"""Execute the hardened 11-check offline verification suite."""`
  and log output states:
  `Starting Hardened Offline A0/A1 No-KG Verification Suite (11 Checks)...`

### 3.2 Root Cause Analysis
Code inspection of `scripts/run_no_kg_ablation_experiment.py` (lines 834–1150) reveals:
- Checks 1 through 11 originally tested:
  1. No live provider calls & strict network isolation
  2. A0 loads KG path and A1 disables graph traversal
  3. Same ticket and flat retrieval candidates
  4. KG Traversal & Serialization Verification
  5. Fusion Ranking Invariance Proof
  6. Both arms use same validator and compiler
  7. Unverified draft cannot proceed to compilation
  8. Failure paths recorded correctly (Permanent HTTP 429)
  9. True Timeout Enforcement & Cooperative Cancellation
  10. Recoverable Transient Failure & Retry Recovery
  11. Workflow Service Defect Regression (`graph_service=None`)
- Subsequently, **Check 12 ("Baseline and Database Integrity Preservation")** was added to ensure `data/app.db` and historical ablation outputs remained invariant during test execution.
- The developer appended Check 12 to the verification function, but did not update the logger string or function docstring from "11 Checks" to "12 Checks".

### 3.3 Authoritative Reconciliation
- **Total Executed Verification Checks:** **12**
- **Total Passing Checks:** **12/12 (100% PASS)**
- **Docstring Discrepancy:** The text `11 Checks` in `scripts/run_no_kg_ablation_experiment.py` is an un-updated docstring reflecting Revision 1 of the test suite. The authoritative executed result is **12/12 PASS**.
