# LLM Generation Stability Evaluation Results

> [!WARNING]
> **EXPERIMENT STATUS: INCOMPLETE DUE TO PROVIDER QUOTA AND NETWORK TIMEOUT LIMITATIONS**  
> This experiment represents an empirical pilot on Google Gemini Free Tier under live network constraints. Due to external provider quota exhaustion (HTTP 429) and network read timeouts, only 9 of the planned 15 calls succeeded. The experiment is reported transparently as a bounded stability sample rather than a completed full dataset.

> **Scientific Finding:** The stability experiment evaluates the selected Gemini model under fixed SigmaGen grounded contexts and a fixed sampling configuration. Output variation among successful generations was observed under identical frozen contexts and fixed sampling configuration; variability was observed despite `temperature=0.0`.

---

## 1. Experimental Configuration & Operational Setup

The LLM Generation Stability Experiment assesses whether repeated stochastic LLM invocations produce consistent, schema-valid, and grounded Detection Specifications when supplied with identical frozen context bundles.

| Configuration Dimension | Parameter Value | Architectural / Operational Note |
|---|---:|---|
| **LLM Provider** | `GeminiProvider` | Google Gemini Developer REST API |
| **Model Identifier** | `gemini-3.6-flash` | Production Flash model checkpoint |
| **Provider Operating Mode** | `EXTERNAL_LIVE_PROVIDER` | Live remote network API invocations |
| **Sampling Temperature** | `temperature=0.0` | Greedy/deterministic sampling intent |
| **Structured Output Mode** | `JSON-mode generation with local Pydantic schema validation` | Local schema parsing enforcing `LLMDetectionSpecificationDraft` |
| **Experimental Scope** | **3 tickets × 5 repetitions = 15 attempts** | Bounded empirical stability matrix |
| **Context Fingerprinting** | SHA-256 Hash of Evidence Context | Verified invariant across all 5 runs per ticket |
| **Generation Architecture** | `KG_ASSISTED` | Grounded context produced by KG + Evidence Fusion |

---

## 2. API Execution & Infrastructure Resilience

Across the 15 planned invocations, execution was constrained by external provider and network rate limits:

| Metric | Count | Percentage | Methodological Impact |
|---|---:|---:|---|
| **Total Attempted Invocations** | **15** | 100.0% | 5 runs across 3 representative tickets |
| **Successful Provider Responses** | **9** | **60.0%** | Full JSON payload returned and parsed |
| **Failed Invocations** | **6** | **40.0%** | Provider communication blocked |
| - *Network Read Timeouts (60s limit)* | 3 | 20.0% | Transient timeout on `TICKET-LIVE-E2E-002` (rep 1) and `TICKET-LIVE-E2E-003` (rep 1, 2) |
| - *Quota Exhaustion (HTTP 429)* | 3 | 20.0% | Daily Free Tier quota exhausted on `TICKET-LIVE-E2E-003` (rep 3, 4, 5) |
| **Schema-Valid Draft Responses** | **9 / 9** | **100.0%** | 0 JSON syntax or Pydantic validation errors |
| **Successful Validator Executions** | **9 / 9** | **100.0%** | 0 validator crashes or unhandled exceptions |

---

## 3. Validation Gate & Grounding Quality Outcomes

All 9 successfully returned drafts were processed by [`DetectionSpecValidator`](../../backend/rule_generation/detection_spec_validator.py):

| Quality Gate Status | Count | Rate of Validated Drafts (N=9) | Rate of All Invocations (N=15) | Description |
|---|---:|---:|---:|---|
| **`VERIFIED`** | **1** | **11.1%** | **6.7%** | Fully grounded and compliant with all contract rules |
| **`NEEDS_REVISION`** | **8** | **88.9%** | **53.3%** | Grounding violation detected; compilation gated |
| **`REJECTED`** | **0** | **0.0%** | **0.0%** | Critical schema or ungrounded logic rejection |
| **`GENERATION_FAILED`** | 6 | N/A | 40.0% | Provider/network failure prior to draft generation |

### Validator Error Taxonomy Breakdown
Among the 8 drafts assigned `NEEDS_REVISION`:
- **`LOG_SOURCE_GROUNDING` (8 occurrences):** The model repeatedly proposed log source services (e.g. `powershell`, `sysmon`) that were not grounded in the ticket's explicit `required_log_sources` list (`['process_creation']`).
- **`OPERATOR_VALIDITY` (1 occurrence):** On `TICKET-LLM-001` rep 3, the model specified criterion `sel_2` with operator `contains` paired with a list value instead of a string scalar.

*Note on Error Overlap:* The 9 error occurrences were observed across 8 distinct non-compliant drafts because 1 draft (`TICKET-LLM-001` rep 3) simultaneously triggered both `LOG_SOURCE_GROUNDING` and `OPERATOR_VALIDITY`.

---

## 4. Evaluability & Corrected Stability Metrics

Pairwise stability comparison requires at least 2 successful generations per ticket ($N \ge 2$) to avoid artificially inflated Jaccard scores:

- **`TICKET-LLM-001`:** **EVALUABLE** (5 successful calls, 0 verified, 5 needs revision)
- **`TICKET-LIVE-E2E-002`:** **EVALUABLE** (4 successful calls, 1 verified, 3 needs revision)
- **`TICKET-LIVE-E2E-003`:** **NOT EVALUABLE** (`NOT_EVALUABLE_INSUFFICIENT_SAMPLES` due to 0 successful calls)

### Per-Ticket & Corrected Overall Stability Metrics

| Ticket ID | Architecture | Runs (Succ/Total) | Verified | Field Jaccard | ATT&CK Jaccard | Selection Fields Jaccard | Selection Values Jaccard | Log Source Agreement | Condition Agreement | Context SHA-256 Fingerprint |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| `TICKET-LLM-001` | `KG_ASSISTED` | 5 / 5 | 0 (0.0%) | 1.000 | 1.000 | 1.000 | 0.400 | 40.0% | 30.0% | `334b8e75380471836a...` |
| `TICKET-LIVE-E2E-002` | `KG_ASSISTED` | 4 / 5 | 1 (25.0%) | 1.000 | 1.000 | 1.000 | 0.667 | 50.0% | 100.0% | `5595a4c3b7ca72b13c...` |
| `TICKET-LIVE-E2E-003` | `KG_ASSISTED` | 0 / 5 | 0 (N/A) | *N/A* | *N/A* | *N/A* | *N/A* | *N/A* | *N/A* | `4b32f20b6d17403054...` |
| **Overall Macro-Mean (Evaluable Tickets)** | -- | **9 / 15** | **1 (11.1%)** | **1.000** | **1.000** | **1.000** | **0.533** | **45.0%** | **65.0%** | *Fixed Invariant Contexts* |

*Aggregation Methodology:* The overall stability metrics represent unweighted macro-averages computed strictly across the 2 evaluable tickets:
$$\text{Mean Selection Values Jaccard} = \frac{0.400 + 0.6667}{2} = 0.5333 \approx 53.3\%$$
$$\text{Mean Log Source Agreement} = \frac{40.0\% + 50.0\%}{2} = 45.0\%$$
$$\text{Mean Condition Agreement} = \frac{30.0\% + 100.0\%}{2} = 65.0\%$$
`TICKET-LIVE-E2E-003` is excluded from stability aggregation to maintain statistical integrity.

---

## 5. Latency & Token Consumption Analysis

### Latency Disaggregation (Milliseconds)

| Cohort | Attempts | Mean (ms) | Median (ms) | Min (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|
| **All Invocations** (`all_attempt_latency`) | 15 | 31,694.3 | 29,486.0 | 610.3 | 60,852.8 |
| **Successful Calls** (`successful_generation_latency`) | 9 | 28,993.8 | 21,126.3 | 12,598.8 | 58,716.8 |
| **Failed Calls** (`failed_attempt_latency`) | 6 | 35,745.1 | 45,823.7 | 610.3 | 60,852.8 |

*Observation:* Failed attempts exhibited higher mean latency (35.7s vs 29.0s) due to the 60-second read timeout thresholds and internal retry intervals prior to failure.

### Token Consumption (Successful Calls, N=9)

| Token Type | Mean | Median | Min | Max | Standard Deviation Context |
|---|---:|---:|---:|---:|---|
| **Input Tokens** | 5,980.3 | 5,783.0 | 5,783.0 | 6,227.0 | Controlled prompt size with frozen evidence bundles |
| **Output Tokens** | 877.8 | 855.0 | 732.0 | 1,098.0 | Structured JSON draft payload size |
| **Total Tokens** | 9,524.8 | 9,901.0 | 8,340.0 | 10,568.0 | Invariant context overhead |

*Token Accounting Verification & Discrepancy Analysis:*  
In the serialized raw artifacts (`llm_stability_summary.json` and `llm_stability_trials.csv`), mean input tokens are 5,980.3 and mean output tokens are 877.8 (summing to 6,858.1), whereas mean total tokens are reported as 9,524.8. Inspection of `GeminiProvider` confirms that these three values were extracted directly from the Gemini API `usageMetadata` response object: `promptTokenCount`, `candidatesTokenCount`, and `totalTokenCount`. The observed delta ($9,524.8 - 6,858.1 = +2,666.7$ tokens on average, varying between 1,805 and 3,613 tokens per trial) reflects server-side token accounting by the Gemini API endpoint, which includes internal reasoning/thinking tokens (e.g., `thoughtsTokenCount`) or system/schema processing overhead within `totalTokenCount` that is excluded from `candidatesTokenCount`. Because the raw nested `usageMetadata` JSON payload was not serialized to disk during the run, the exact internal sub-allocation cannot be retroactively verified from frozen artifacts and is documented as an observed API accounting characteristic.

---

## 6. Core Scientific Findings & Discussion

### Finding 1: Structural Stability Does Not Imply Grounding Correctness
The experiment reveals a fundamental dissociation between syntactic/topological stability and semantic grounding correctness:
- **Required Fields Jaccard = 1.000 (100.0%)** and **ATT&CK Technique Jaccard = 1.000 (100.0%)**: Under greedy decoding, the model consistently extracted identical field schemas and ATT&CK mappings.
- **Verification Pass Rate = 11.1% (1/9)**: Despite structural stability across fields and techniques, 8 out of 9 drafts violated grounding constraints by introducing ungrounded log source services. This demonstrates that high Jaccard stability cannot serve as a proxy for detection trust.

### Finding 2: Invariance Deficit Under Deterministic Sampling
Despite enforcing `temperature=0.0`, the model exhibited non-trivial output divergence across identical frozen contexts:
- **Log Source Agreement was only 45.0%**, oscillating between `service: "powershell"` and `service: "sysmon"`.
- **Condition Agreement was 65.0%**, with variation in Boolean grouping and criterion naming.
- **Selection Values Jaccard was only 53.3%**, showing variance in exact literal matching values.

### Prohibited Overclaims
1. **Do not claim Gemini is completely deterministic:** Empirical agreement rates of 45–65% contradict claims of output determinism at `temperature=0.0`.
2. **Do not attribute variation exclusively to GPU hardware nondeterminism:** While distributed batching and floating-point non-associativity contribute to minor logits variation, the discrete token shifts observed (e.g. `powershell` vs `sysmon`) represent model selection variance under borderline probability distributions.
3. **Do not claim 5 runs generalize universally:** 5 repetitions provide a short-term empirical snapshot of variance but cannot prove mathematical bounds.

---

## Source Artifacts

All stability metrics and latency statistics were verified from:

- [`outputs/llm_stability_gemini_final/llm_stability_summary.json`](../../outputs/llm_stability_gemini_final/llm_stability_summary.json)
- [`outputs/llm_stability_gemini_final/llm_stability_summary.md`](../../outputs/llm_stability_gemini_final/llm_stability_summary.md)
- [`outputs/llm_stability_gemini_final/llm_stability_trials.csv`](../../outputs/llm_stability_gemini_final/llm_stability_trials.csv)
