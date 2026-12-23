# Integrated Experimental Results Across Evaluation Phases

This document provides a unified, cross-phase synthesis of all empirical evaluation experiments conducted on the SigmaGen detection engineering framework. It serves as the primary scientific source for the Experimental Results, Analysis, and Discussion chapters of the master's thesis.

---

## 1. Master Experimental Summary Matrix

| Evaluation Dimension | Core Research Question | Experimental Scope & Denominator | Primary Metrics Evaluated | Main Empirical Result | Scientific Interpretation | Primary Limitations |
|---|---|---|---|---|---|---|
| **Grounding Quality Evaluation** | Does the deterministic validator effectively enforce evidence citation and grounding rules on structured drafts? | **28 structured drafts** across 19 unique tickets (`CONTROLLED_TEST_PROVIDER`, `controlled-deterministic-v1`) | - Verification Pass Rate<br>- Validation Failure Rate<br>- 8 Error Categories | - **92.9% Pass Rate** (26/28)<br>- **7.1% Failure Rate** (2/28)<br>- 1 ATT&CK violation<br>- 1 Unsupported claim | The validator reliably intercepts formal grounding and citation violations prior to rule compilation. | Controlled test cohort only; does **not** evaluate live LLM hallucination or arbitrary natural language falsehoods. |
| **LLM Generation Stability Evaluation** | Do stochastic live LLMs produce stable, schema-valid, and grounded drafts under identical frozen contexts? | **15 attempted invocations** (3 tickets × 5 runs) on `gemini-3.6-flash` (`temperature=0.0`) | - Provider Success Rate<br>- Structured Output Validity<br>- Verification Pass Rate<br>- Pairwise Jaccard & Agreement | - **60.0% Provider Success** (9/15)<br>- **100% Schema Validity** (9/9)<br>- **11.1% Verified Rate** (1/9)<br>- **Fields Jaccard: 1.000**<br>- **Log Source Agreement: 45.0%** | Structural/schema stability is high, but output variation occurs despite `temperature=0.0`; structural stability does not imply grounding correctness. | **Incomplete sample** due to provider quota (3) and read timeouts (3); single model; short-term variance snapshot. |
| **Executable Detection Predicate Robustness Evaluation** | Does a fixed detection specification maintain detection capability when the same behavior is expressed through diverse telemetry variants? | **26 telemetry variants** (16 positives + 10 hard negatives) for `LR-WIN-PS-001` (`case_01_powershell_encoded`) | - Variant Recall<br>- Hard Negative FPR<br>- Per-Group Recall<br>- Observed Robustness Gap | - **75.0% Recall** (12/16)<br>- **0.0% FPR** (0/10)<br>- **25.0% Robustness Gap**<br>- Syntax Recall: 25.0%<br>- Format/IOC Recall: 100% | Multi-predicate process scoping eliminates false positives on tested benign utilities, but literal flag and path dependencies introduce evasion sensitivity. | Bounded fixture evaluation; reconstructed executable predicates evaluated via AST evaluator; not direct execution of compiled Sigma YAML. |

---

## 2. Cross-Phase Experimental Findings

The integration of results across Grounding Quality, LLM Stability, and Predicate Robustness yields five overarching scientific findings:

### Finding 1: Structured Output Validity Does Not Guarantee Grounding Correctness
- **Empirical Evidence:** In the live Gemini stability experiment, **100.0% (9/9) of successful model outputs were perfectly schema-valid JSON** matching `LLMDetectionSpecificationDraft`. However, **only 11.1% (1/9) achieved `VERIFIED` status** under the deterministic grounding gate; 88.9% (8/9) were assigned `NEEDS_REVISION`.
- **Significance:** Standard LLM developer practices that rely solely on JSON schema constraints or Pydantic validation are fundamentally insufficient for detection engineering. Syntactic compliance ensures well-formed JSON conforming to the schema specification, but does not prevent ungrounded telemetry assumptions (e.g. inventing ungrounded log source services).

### Finding 2: Generation Stability Does Not Imply Trustworthy Detection Logic
- **Empirical Evidence:** Pairwise Jaccard similarity across evaluable live tickets demonstrated **100.0% stability for Required Fields (`Jaccard = 1.000`)** and **100.0% stability for ATT&CK Technique Mapping (`Jaccard = 1.000`)**. Yet, overall verification pass rate remained at **11.1%**.
- **Significance:** A model can be highly deterministic in choosing fields and technique tags while consistently failing fine-grained grounding constraints. Stability metrics must never be treated as a surrogate for correctness.

### Finding 3: Deterministic Grounding Validation Is a Critical Quality Boundary
- **Empirical Evidence:** Across both controlled drafts ($N=28$) and live LLM drafts ($N=9$), `DetectionSpecValidator` deterministically intercepted every ungrounded draft exhibiting defined contract violations before rule compilation:
  - In controlled testing, it caught an ungrounded technique mapping (`ATTACK_GROUNDING`) and an unsupported observable claim (`UNSUPPORTED_CLAIM`).
  - In live LLM testing, it intercepted 8 instances of ungrounded log source services (`LOG_SOURCE_GROUNDING`) and 1 invalid list operator (`OPERATOR_VALIDITY`).
- **Significance:** Automated rule generation without a hard, deterministic post-generation validation gate introduces severe supply-chain risks into SIEM/EDR rule catalogs by permitting ungrounded telemetry assumptions to compile directly into deployable rules.

### Finding 4: Multi-Predicate Scoping Improves Specificity on Tested Controls
- **Empirical Evidence:** In the behavioral robustness evaluation, the grounded detection specification (`LR-WIN-PS-001`), which enforces dual-predicate scoping (`Image endswith powershell.exe` AND `CommandLine contains -enc`), achieved **0.0% False Positive Rate** across all 10 hard negatives. In contrast, the `Minimal Literal-Match Robustness Baseline` (unscoped `-enc` keyword search) suffered a **10.0% FPR**, falsely alerting on `certutil.exe -encode payload.bin`.
- **Significance:** Grounded contextual scoping derived from structured CTI prevents keyword collisions on the evaluated legitimate administrative utilities, illustrating an empirical approach to mitigating alert fatigue in security monitoring.

### Finding 5: Literal Option Dependencies Create Evasion Sensitivity
- **Empirical Evidence:** While resilient against casing, whitespace padding, and payload variations (100% recall), the grounded detection specification achieved only **25.0% recall on syntax variations**, missing documented parameter abbreviations (`-e`, `-ec`) and slash delimiters (`/enc`), and failed on modern PowerShell Core binaries (`pwsh.exe`). This resulted in an **Observed Robustness Gap of 25.0%** (or 20.0% in hyphen-only sensitivity analysis).
- **Significance:** Multi-predicate scoping reduces false-positive alerts on tested controls, but when predicates rely on exact command-line substring literals, detection remains vulnerable to simple CLI syntactic variation.

---

## 3. Detailed Phase-by-Phase Results Synthesis

### 3.1 Grounding Quality Evaluation (Stage 8 Gate Verification)
- **Cohort:** 28 structured drafts evaluated across 19 tickets.
- **Provider Environment:** `CONTROLLED_TEST_PROVIDER` (Deterministic seeded mock provider).
- **Validation Results:**
  - 26 Verified (92.9% Verification Pass Rate).
  - 2 Needs Revision (7.1% Validation Failure Rate).
  - 0 Rejected, 0 Unknown.
- **Error Distribution:**
  - 1 `ATTACK_GROUNDING` (Technique mapping not grounded in ticket evidence).
  - 1 `UNSUPPORTED_CLAIM` (Observable claim mismatch).
- **Key Caveat:** Measures deterministic verification coverage; must never be claimed as a live LLM hallucination rate.

### 3.2 LLM Generation Stability Evaluation (Live Gemini Free Tier Pilot)
- **Experimental Matrix:** 3 representative tickets × 5 runs = 15 attempts.
- **Live Provider:** `GeminiProvider` (`gemini-3.6-flash`, `temperature=0.0`, JSON-mode).
- **Operational Execution:**
  - 9 Successful provider responses (60.0% provider availability).
  - 6 Failed attempts (3 network timeouts of 60s, 3 HTTP 429 quota exhaustion errors).
  - 9/9 Schema valid (100.0%).
  - 1/9 Verified (11.1% pass rate on validator-evaluated drafts; 1/15 = 6.7% overall).
- **Evaluable Stability Cohort ($N \ge 2$):**
  - `TICKET-LLM-001` (5 runs): Fields Jaccard 1.0, ATT&CK Jaccard 1.0, Log Source Agreement 40.0%, Condition Agreement 30.0%.
  - `TICKET-LIVE-E2E-002` (4 runs): Fields Jaccard 1.0, ATT&CK Jaccard 1.0, Log Source Agreement 50.0%, Condition Agreement 100.0%.
  - `TICKET-LIVE-E2E-003` (0 runs): Excluded from stability calculation (`NOT_EVALUABLE_INSUFFICIENT_SAMPLES`).
- **Corrected Evaluable Macro-Mean Stability:**
  - Required Fields Jaccard: **1.000**
  - ATT&CK Jaccard: **1.000**
  - Selection Fields Jaccard: **1.000**
  - Selection Values Jaccard: **0.533**
  - Log Source Agreement: **45.0%**
  - Condition Agreement: **65.0%**
- **Error Category Aggregation:** The 8 drafts assigned `NEEDS_REVISION` exhibited 9 error occurrences (8 `LOG_SOURCE_GROUNDING`, 1 `OPERATOR_VALIDITY`) because 1 draft exhibited both errors simultaneously.
- **Latency Breakdown:**
  - `all_attempt_latency`: Mean = 31,694 ms, Median = 29,486 ms.
  - `successful_generation_latency`: Mean = 28,994 ms, Median = 21,126 ms.
  - `failed_attempt_latency`: Mean = 35,745 ms, Median = 45,824 ms.

### 3.3 Executable Detection Predicate Robustness Evaluation (AST Replay)
- **Target Specification:** `LR-WIN-PS-001` (Version 1, `case_01_powershell_encoded`, `TICKET-LLM-001`).
- **Execution Semantics:** Deterministic predicate and condition AST evaluator executing reconstructed predicates (`Image endswith powershell.exe` AND `CommandLine contains -enc`).
- **Telemetry Benchmark:** 26 variants (16 positive attack variants + 10 hard negative controls).
- **Primary Results (16 Positives):**
  - Original Case Detected: **YES**.
  - Matched Positives: 12.
  - Missed Positives: 4 (`-e`, `-ec`, `/enc`, `pwsh.exe`).
  - Variant Recall: **75.0%**.
  - Hard Negative FPR: **0.0%** (10/10 True Negatives).
  - Observed Robustness Gap: **25.0%**.
- **Sensitivity Subset (15 Positives, excluding `/enc`):**
  - Variant Recall: **80.0%** (12/15).
  - Syntax Variant Recall: **33.3%** (1/3).
  - Observed Robustness Gap: **20.0%**.
- **Comparative Baseline (`BASELINE_MINIMAL_LITERAL_MATCH`):**
  - Recall: 81.2% (13/16).
  - Hard Negative FPR: 10.0% (1/10, false alarm on `certutil.exe -encode`).

---

## 4. Threats to Validity

### 4.1 Internal Validity
- **Validator Rule Correctness:** Grounding quality evaluation depends on the correctness of `DetectionSpecValidator` logic. While unit-tested across known failure modes, edge cases outside the implemented taxonomy could yield undetected grounding defects.
- **Fixture Design:** Robustness variants were constructed by security domain expertise following documented PowerShell attack patterns. Potential researcher bias in variant selection is mitigated by testing across four orthogonal variation dimensions (syntax, formatting, paths, payloads) and including rigorous negative controls.

### 4.2 External Validity
- **Generalization Across Threat Landscapes:** Evaluations were conducted on focused representative cases (e.g. PowerShell encoding, scheduled tasks, network C2). Results cannot be assumed to represent all ATT&CK tactics without broader evaluation.
- **Model Diversity:** Live stability was evaluated exclusively on `gemini-3.6-flash`. Performance across other model families (GPT-4o, Claude 3.5 Sonnet) remains an empirical open question.

### 4.3 Construct Validity
- **Validator Pass vs Ground Truth Truthfulness:** A draft passing the validator satisfies structural provenance contracts against ticket context. This provides deterministic structural traceability against the ticket context, but does not establish whether the underlying intelligence itself is empirically true in the real world.
- **Stability vs Correctness:** High Jaccard similarity measures repeatability, not correctness or security quality.
- **Robustness Gap Scope:** The observed robustness gap measures evasion within the bounded 26-variant fixture; it does not compute a mathematical upper bound on unconstrained adversarial evasion.

### 4.4 Infrastructure Limitations
- **Free Tier Constraints:** The Gemini Stability sample was capped at 9 successful generations due to remote HTTP 429 quota limits and network read timeouts. It serves as an empirical proof-of-concept rather than an exhaustive population study.

---

## Source Artifacts

The unified metrics in this integrated report are traceable to:

1. **Grounding Quality:**
   - [`outputs/grounding_evaluation/grounding_quality_summary_controlled_test_provider.md`](../../outputs/grounding_evaluation/grounding_quality_summary_controlled_test_provider.md)
   - [`outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json`](../../outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json)
2. **LLM Generation Stability:**
   - [`outputs/llm_stability_gemini_final/llm_stability_summary.json`](../../outputs/llm_stability_gemini_final/llm_stability_summary.json)
   - [`outputs/llm_stability_gemini_final/llm_stability_summary.md`](../../outputs/llm_stability_gemini_final/llm_stability_summary.md)
   - [`outputs/llm_stability_gemini_final/llm_stability_trials.csv`](../../outputs/llm_stability_gemini_final/llm_stability_trials.csv)
3. **Behavioral Robustness:**
   - [`outputs/behavioral_robustness/robustness_variants.json`](../../outputs/behavioral_robustness/robustness_variants.json)
   - [`outputs/behavioral_robustness/robustness_results.csv`](../../outputs/behavioral_robustness/robustness_results.csv)
   - [`outputs/behavioral_robustness/robustness_summary.json`](../../outputs/behavioral_robustness/robustness_summary.json)
   - [`outputs/behavioral_robustness/robustness_summary.md`](../../outputs/behavioral_robustness/robustness_summary.md)
