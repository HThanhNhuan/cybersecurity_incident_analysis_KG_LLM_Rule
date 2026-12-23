# SIGMAGEN SCIENTIFIC AUDIT — BATCH 2 EVIDENCE LOCK
# DOCUMENT 02: LIVE LLM GROUNDING & VALIDATION ERROR AUDIT

**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
*(Cybersecurity Incident Analysis Based on Large Language Models and Knowledge Graphs to Support Detection Rule Generation)*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Audit Milestone:** APP-5 Batch 2 — Evidence Lock & P0 Execution Readiness  
**Status:** **AUTHORITATIVE SCIENTIFIC VERIFICATION (READ-ONLY INSPECTION)**

---

## 1. Overview of Live LLM Execution Records

The repository contains two distinct historical sets of external-provider live LLM execution records:
1. **The Historical OpenAI Pilot (Phase LLM-1.2B):** Initial exploratory pilot on `gpt-6-luna` across 3 attempts (`outputs/live_llm_pilot/`).
2. **The Final Gemini Stability Pilot (Phase LLM Stability):** Systematic multi-run stability experiment on `gemini-3.6-flash` across 15 attempted calls (`outputs/llm_stability_gemini_final/`).

---

## 2. In-Depth Audit of the Live Gemini Stability Pilot

### 2.1 Operational & Model Configuration
- **Artifact Source:** [`outputs/llm_stability_gemini_final/llm_stability_trials.csv`](file:///c:/CT502H/thesis-cti/outputs/llm_stability_gemini_final/llm_stability_trials.csv)  
  **SHA-256:** `A7FF2F0FC1AD339147C36AB7554126FC3B771306AC2125EC9036D38DB8319C9C`
- **Summary Artifact:** [`outputs/llm_stability_gemini_final/llm_stability_summary.json`](file:///c:/CT502H/thesis-cti/outputs/llm_stability_gemini_final/llm_stability_summary.json)  
  **SHA-256:** `DF03128BBC1C7B031F115410EBA7AE0D0D3AF4ADF8062AFCA9D68A5FE8E92F66`
- **Provider Implementation:** [`backend/detection_spec/gemini_provider.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py) (`GeminiProvider`).
- **Model Checkpoint:** `gemini-3.6-flash` (Google Developer API, Free Tier).
- **Sampling Parameters:** `temperature=0.0`, greedy decoding, JSON mode with local Pydantic model validation.
- **Context Construction:** Bounded evidence bundles constructed via `DetectionContextAssembler` (`max_context_chars = 12,000`). Contexts verified bit-for-bit identical across all 5 repetitions per ticket via SHA-256 fingerprints.

---

### 2.2 Invocations, Latency & Completion Analysis

| Cohort | Planned Calls | Completed Responses | Timeouts (60s) | Quota 429 Errors | Success Rate | Mean Latency (ms) | Median Latency (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `TICKET-LLM-001` (PowerShell) | 5 | 5 | 0 | 0 | **100.0%** (5/5) | 21,195.3 | 13,957.8 |
| `TICKET-LIVE-E2E-002` (Tasks) | 5 | 4 | 1 | 0 | **80.0%** (4/5) | 38,735.0 | 39,535.0 |
| `TICKET-LIVE-E2E-003` (C2 Network) | 5 | 0 | 2 | 3 | **0.0%** (0/5) | 38,201.8 | 30,987.3 |
| **Overall Operational Total** | **15** | **9** | **3** | **3** | **60.0%** (9/15) | **31,694.3** | **29,486.0** |

*Root Cause of Failures on Ticket 003:*
- Repetitions 1 and 2 encountered socket read timeouts exceeding the configured 60.0-second limit.
- Repetitions 3, 4, and 5 triggered HTTP 429 `RESOURCE_EXHAUSTED`:
  `"Generate content requests per day limit exceeded on Free Tier. limit: 20, model: gemini-3.6-flash. Please retry in 3h57m53s."`
- In accordance with fail-closed invariants, the harness immediately halted blind retries to prevent retry storms.

---

### 2.3 Row-by-Row Inspection of All Nine Successful Responses

Every successful response returned well-formed JSON conforming 100% to the Pydantic schema for `LLMDetectionSpecificationDraft`. However, when evaluated by `DetectionSpecValidator`, only **1 out of 9** passed grounding validation:

| Trial ID | Target Ticket | Schema Valid? | Validator Gate Status | Validated Confidence | Detected Error Categories | Exact Validation Failure Message Recorded |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| `TICKET-LLM-001_rep1` | `TICKET-LLM-001` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1) | `Unsupported log source service 'powershell': not grounded in required_log_sources ['process_creation'].` |
| `TICKET-LLM-001_rep2` | `TICKET-LLM-001` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1) | `Unsupported log source service 'sysmon': not grounded in required_log_sources ['process_creation'].` |
| `TICKET-LLM-001_rep3` | `TICKET-LLM-001` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1)<br>`OPERATOR_VALIDITY` (1) | `Unsupported log source service 'powershell': not grounded in required_log_sources ['process_creation'].`<br>AND: `Criterion 'sel_2' with operator 'contains' requires a string value, got list.` |
| `TICKET-LLM-001_rep4` | `TICKET-LLM-001` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1) | `Unsupported log source service 'sysmon': not grounded in required_log_sources ['process_creation'].` |
| `TICKET-LLM-001_rep5` | `TICKET-LLM-001` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1) | `Unsupported log source service 'powershell': not grounded in required_log_sources ['process_creation'].` |
| `TICKET-LIVE-E2E-002_rep2` | `TICKET-LIVE-E2E-002` | **YES** | **`VERIFIED`** | **1.000** | **NONE (0)** | *(Passed all 8 validation dimensions cleanly. Zero validation messages).* |
| `TICKET-LIVE-E2E-002_rep3` | `TICKET-LIVE-E2E-002` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1) | `Unsupported log source service 'sysmon': not grounded in required_log_sources ['process_creation'].` |
| `TICKET-LIVE-E2E-002_rep4` | `TICKET-LIVE-E2E-002` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1) | `Unsupported log source service 'sysmon': not grounded in required_log_sources ['process_creation'].` |
| `TICKET-LIVE-E2E-002_rep5` | `TICKET-LIVE-E2E-002` | **YES** | `NEEDS_REVISION` | 0.400 | `LOG_SOURCE_GROUNDING` (1) | `Unsupported log source service 'sysmon': not grounded in required_log_sources ['process_creation'].` |

---

### 2.4 Error Taxonomy & Violation Overlap Analysis

1. **Total Non-Compliant Drafts:** **8** (out of 9 successful responses $\implies \mathbf{88.9\%}$).
2. **Total Violation Occurrences:** **9** error instances.
3. **Distribution Across Error Categories:**
   - **`LOG_SOURCE_GROUNDING` (8 occurrences, 88.9% of drafts):**  
     In all 8 failed drafts, the LLM attempted to specify a concrete Windows service name (`powershell` 3 times; `sysmon` 5 times) instead of adhering to the abstract category authorized by the ticket (`category: process_creation`). Although `sysmon` and `powershell` are real Windows logging facilities, they were not grounded in the specific evidence items provided in the context bundle.
   - **`OPERATOR_VALIDITY` (1 occurrence, 11.1% of drafts):**  
     In `TICKET-LLM-001` rep 3, the model specified criterion `sel_2` using operator `contains` paired with an array/list value (`['powershell.exe', 'pwsh.exe']`), violating the semantic requirement that `contains` operates on scalar strings (requiring operator `in` for lists).
4. **Violation Overlap Breakdown:**
   - **7 drafts** exhibited exactly 1 violation category (`LOG_SOURCE_GROUNDING`).
   - **1 draft** (`TICKET-LLM-001` rep 3) overlapped **2 violation categories** (`LOG_SOURCE_GROUNDING` + `OPERATOR_VALIDITY`).
   - **0 drafts** exhibited `ATTACK_GROUNDING`, `EVIDENCE_CITATION`, or `ANTI_LEAKAGE` violations.

---

### 2.5 Crucial Methodological Distinction: Validator Rejection vs. Proven Hallucination

A vital scientific distinction must be maintained in the thesis report:
- **Validator Rejection Does NOT Automatically Mean Factual Hallucination:**  
  When `gemini-3.6-flash` output `service: sysmon` or `service: powershell`, the model was **not** hallucinating fictional words out of thin air. In real-world enterprise environments, PowerShell executions are indeed recorded in Microsoft-Windows-PowerShell/Operational or Sysmon Event ID 1.  
  However, under SigmaGen's strict **fail-closed grounding contract**, the model is forbidden from introducing external domain knowledge not explicitly grounded in the ticket's `required_log_sources`.
- **The Finding Is Epistemological Grounding, Not Pure Text Hallucination:**  
  The 88.9% failure rate proves that **unconstrained LLMs will persistently inject pre-trained assumptions that exceed the provided context**, even when instructed to stay strictly grounded. This confirms the necessity of `DetectionSpecValidator` as an architectural quality boundary.

---

### 2.6 Retry / Repair Flow & Downstream Rule Compilation Status

- **Automated Repair in Stability Experiment:**  
  In the Gemini stability evaluation, the single-repair flow was **deliberately disabled** (`max_repair_attempts = 0`). The objective was to measure the raw initial generation variance of the foundation model across independent calls under greedy sampling ($T=0.0$).
- **Gating of Downstream Rule Compilation:**  
  - For the 8 drafts assigned `NEEDS_REVISION`, `GenerationWorkflowService` adhered to its fail-closed invariant: **compilation was blocked**. Zero Sigma rules were compiled for those 8 drafts.
  - For the 1 draft assigned `VERIFIED` (`TICKET-LIVE-E2E-002` rep 2), the specification was authorized, compiled by `DeterministicSigmaCompiler` into valid Sigma YAML, validated by `ExternalSigmaValidator` with pySigma `PASS`, and translated to Splunk SPL.

---

## 3. Audit of the Historical OpenAI Pilot (`gpt-6-luna`)

The historical pilot recorded in [`outputs/live_llm_pilot/llm12b_live_pilot_report.md`](file:///c:/CT502H/thesis-cti/outputs/live_llm_pilot/llm12b_live_pilot_report.md) provides complementary evidence from a different model family:

- **Provider Implementation:** `backend/detection_spec/openai_provider.py` (`OpenAIResponsesProvider`, `openai==3.31.0`).
- **Model Checkpoint:** `gpt-6-luna`.
- **Attempt #1:** Failed immediately with HTTP 400 (Client Error) because the `gpt-6-luna` API endpoint rejected explicit `temperature` parameters.
- **Attempt #2:** Successfully completed API call (9,788 ms, 4,629 tokens). Parsed valid JSON. The validator intercepted a grounding inconsistency: the draft cited `ev_ip_002` in top-level evidence IDs without citing it in any selection condition. Assigned `NEEDS_REVISION` with confidence `0.40`. Compilation blocked.
- **Attempt #3:** Executed after prompt hardening (adding the explicit evidence set-union invariant). Successfully completed API call (9,296 ms, 4,884 tokens). Clean initial generation adhering to all grounding invariants. Assigned `VERIFIED` with confidence `0.95`. Rule compiled and registered.

---

## 4. Synthesis: Scientific Conclusions for the Thesis Defense

1. **Multi-Model Consistency of the Core Finding:**  
   Both Google Gemini (`gemini-3.6-flash`) and OpenAI (`gpt-6-luna`) demonstrated the same phenomenon: unconstrained initial generations produce schema-valid JSON that fails fine-grained grounding checks (citation inconsistencies in OpenAI Attempt #2; ungrounded log source services in Gemini).
2. **Deterministic Gating Prevents Downstream Pollution:**  
   In both provider pilots, the deterministic validation gate successfully intercepted non-compliant proposals before rule compilation, guaranteeing that zero ungrounded drafts entered the detection rule catalog.
3. **Sampling Invariance Deficit:**  
   The Gemini experiment proved that greedy sampling ($T=0.0$) does not guarantee deterministic outputs across independent network invocations, highlighting the need for system-level verification rather than relying on LLM parameter settings.
