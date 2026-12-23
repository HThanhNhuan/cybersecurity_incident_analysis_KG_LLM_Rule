# Targeted Scientific Audit & Empirical Closure Report

> **Official Approved Thesis Title:**  
> *"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"*  
> **System Name:** **SigmaGen** (LLM-Assisted CTI Analysis and Detection Engineering Framework)  
> **Document Identifier:** `docs/research_results/07_final_targeted_audit_closure.md`  
> **Audit Target:** SigmaGen Master's Thesis Research Repository (`thesis-cti`)  
> **Audit Timestamp:** 2026-11-14T16:25:00+07:00  
> **Auditor Roles:** Senior Cybersecurity Research Engineer, Detection Engineering Researcher, Scientific Auditor, Thesis Methodology Reviewer  

---

## 1. Executive Summary & Purpose

This document provides the authoritative closure report for the targeted scientific follow-up review requested prior to declaring the SigmaGen research evidence package frozen. 

It audits the six core documents under `docs/research_results/` and addresses seven specific methodological and empirical criteria:
1. Removal of unsupported counterfactual compilation claims.
2. Formal distinction between documentation reconciliation and active scientific limitations, specifically analyzing historical semantic exposure on development Cases 01–03.
3. Auditable 1-to-1 reconciliation of all 14 detected and fixed issues in the Contradiction & Issue Register.
4. Deep verification and technical explanation of Gemini API token accounting discrepancies.
5. Removal of conflated "precision/recall" terminology from Grounding Quality metrics.
6. Replacement of residual absolute scientific claims ("structurally necessary", unqualified "guarantees") with bounded formulations.
7. Verification and standardization of the official supervisor-approved Vietnamese thesis title and system name.

---

## 2. Itemized Targeted Audit Findings & Applied Corrections

### Criterion 1: Counterfactual Compilation Claim Removal

- **Target Document & Section:**  
  [`docs/research_results/05_thesis_results_interpretation.md`](05_thesis_results_interpretation.md) (§4 Architectural Implications)
- **Original Wording:**  
  > *"If SigmaGen compiled LLM drafts directly into Sigma YAML without `DetectionSpecValidator`, 8 out of 9 Gemini drafts would have compiled directly into deployable rules containing ungrounded log source services."*
- **Evidence Inspected:**  
  Serialized stability artifacts in [`outputs/llm_stability_gemini_final/llm_stability_summary.json`](../../outputs/llm_stability_gemini_final/llm_stability_summary.json) and [`llm_stability_trials.csv`](../../outputs/llm_stability_gemini_final/llm_stability_trials.csv). The raw artifacts show that 8 out of 9 successful drafts failed the validator gate (assigned `NEEDS_REVISION`). In the evaluated SigmaGen pipeline, compilation was never invoked for non-compliant drafts. Claiming they "would necessarily have compiled" is an untested counterfactual speculation.
- **Correction Applied:**  
  Replaced with observed factual behavior:  
  > *"In the evaluated workflow, 8 out of 9 Gemini drafts failed the grounding verification gate (due to ungrounded log source services and operator mismatches) and were prevented from proceeding to compilation."*
- **Resolution Status:** **FIXED**

---

### Criterion 2: Distinguishing Documentation Resolution from Active Research Limitations (Cases 01–03)

- **Target Document & Section:**  
  [`docs/research_results/06_final_scientific_consistency_audit.md`](06_final_scientific_consistency_audit.md) (§1 Executive Audit Summary, §9 Remaining Risks and Unverified Claims)
- **Evidence Inspected:**  
  - [`docs/integration/THESIS_RELEASE_CANDIDATE_MANIFEST.md`](../integration/THESIS_RELEASE_CANDIDATE_MANIFEST.md) (Lines 40–42, 131–133)
  - [`docs/08_evaluation/DATA_SPLIT_POLICY.md`](../08_evaluation/DATA_SPLIT_POLICY.md)
  - Historical implementation commits (`dc66755` through `f38dd00`)
- **Analysis:**  
  Reporting "zero unresolved issues" in documentation audits can be misconstrued as claiming the research is free from scientific threats to validity. Specifically, physical directory quarantine (`outputs/kg_v1_runtime/` vs `outputs/kg_eval_labels/`) successfully decoupled runtime generation from evaluation label files, but Cases 01–03 were repeatedly utilized during iterative development and prompt tuning in earlier phases (RULE-1 to RULE-5).
- **Correction Applied:**  
  1. Updated Section 1 of `06_final_scientific_consistency_audit.md` to explicitly state: *"Unresolved Documentation Discrepancies: 0 discrepancies"*, accompanied by a prominent note clarifying that documentation reconciliation does not erase underlying experimental limitations.
  2. Expanded Section 9.4 into a structured analysis:
     - **Potentially Affected Claims:** Historical rule generation accuracy and baseline comparisons (Baselines A, B, C) evaluated directly on Cases 01–03; any claims of generalizable zero-shot synthesis evaluated exclusively on Cases 01–03; and base rule selection for `case_01_powershell_encoded` in Behavioral Robustness (the base rule was derived from a case with developer familiarity; independence cannot be assumed without evidence).
     - **Claims Not Established to be Affected:** Controlled Test Cohort Grounding Quality ($N=28$ across diverse synthetic ticket drafts); live Gemini Stability on fresh E2E tickets (`TICKET-LIVE-E2E-002`, `TICKET-LIVE-E2E-003`); and the Behavioral Robustness *telemetry variant fixture itself* ($N=26$), which evaluates AST predicate evaluation against synthesized CLI variations rather than measuring generation accuracy.
- **Resolution Status:** **FIXED & BOUNDED**

---

### Criterion 3: Full Auditable Reconciliation of All 14 Detected Issues

- **Target Document & Section:**  
  [`docs/research_results/06_final_scientific_consistency_audit.md`](06_final_scientific_consistency_audit.md) (§7 Cross-Document Contradiction & Issue Register)
- **Evidence Inspected:**  
  Full audit log across the five research results documents (`01` through `05`) and the initial audit notes.
- **Analysis:**  
  The initial audit executive summary reported "14 issues detected and fixed", but Section 7 displayed only 5 entries (REG-01 to REG-05), while Section 6 listed 6 overclaim categories, and Section 8 described numerical/scope fixes without unified identifiers. This created a discrepancy between the summary count and the register.
- **Correction Applied:**  
  Unified all 14 issues into an auditable register with distinct tracking IDs:
  - **REG-01 to REG-05 (5 Technical/Structural Contradictions):** Decoupled execution semantics diagram in `05`; non-portable absolute file links across 5 docs; multi-error single draft footnote in `02`; overclaim section heading in `04`; and ambiguous local baseline naming in `03`.
  - **OVC-01 to OVC-06 (6 Scientific Overclaims):** "Proves" in `01`; "Eliminates" in `04`/`05`; "Indispensable" in `04`; "Dramatically improves" in `04`; counterfactual deployment claim in `05`; and operational SOC extrapolation in `04`.
  - **MET-01 to MET-03 (3 Methodological & Numerical Clarifications):** Non-overlapping violation verification in `01`; macro-averaging exclusion formula in `02`; and `/enc` offline runtime PowerShell verification trace in `03`.
- **Resolution Status:** **FIXED (14/14 Accounted 1-to-1)**

---

### Criterion 4: Verification of Token Accounting & API Discrepancy Analysis

- **Target Document & Section:**  
  [`docs/research_results/02_llm_stability_results.md`](02_llm_stability_results.md) (§5 Latency & Token Consumption Analysis)
- **Evidence Inspected:**  
  - [`outputs/llm_stability_gemini_final/llm_stability_summary.json`](../../outputs/llm_stability_gemini_final/llm_stability_summary.json) (`token_summary`)
  - [`outputs/llm_stability_gemini_final/llm_stability_trials.csv`](../../outputs/llm_stability_gemini_final/llm_stability_trials.csv) (columns `input_tokens`, `output_tokens`, `total_tokens`)
  - [`backend/detection_spec/gemini_provider.py`](../../backend/detection_spec/gemini_provider.py) (lines 364–380)
- **Observed Arithmetic & Code Tracing:**  
  - Serialized metrics: Mean Input Tokens = **5,980.33**, Mean Output Tokens = **877.78**, Sum = **6,858.11**. Reported Mean Total Tokens = **9,524.78** (Discrepancy: $+2,666.67$ tokens).
  - Code inspection of `GeminiProvider.generate()`:
    ```python
    usage = data.get("usageMetadata", {})
    input_tokens = usage.get("promptTokenCount")
    output_tokens = usage.get("candidatesTokenCount")
    total_tokens = usage.get("totalTokenCount")
    ```
  - Analysis: The Gemini Developer API returns `usageMetadata` where `promptTokenCount` reflects prompt tokens and `candidatesTokenCount` reflects returned text parts. For reasoning-capable models (e.g. Gemini Flash/Thinking variants), internal reasoning/thinking tokens (e.g., `thoughtsTokenCount`) or system/schema expansion overhead are included in `totalTokenCount` but excluded from `candidatesTokenCount`. In our trials, `totalTokenCount - (promptTokenCount + candidatesTokenCount)` ranged from 1,805 to 3,613 tokens.
  - Verification Constraint: Because `GeminiProvider` only stored the three scalar integers into `GeminiProviderMetadata` and did not persist the raw nested `usageMetadata` object to disk, the exact server-side sub-allocation cannot be retroactively unpacked from frozen artifacts.
- **Correction Applied:**  
  Added an explicit *Token Accounting Verification & Discrepancy Analysis* subsection in `02_llm_stability_results.md` explaining the origin of the numbers from Gemini's API metadata and formally marking the uncollected nested sub-fields as an observed API accounting characteristic.
- **Resolution Status:** **VERIFIED & DOCUMENTED**

---

### Criterion 5: Removal of Grounding Quality Precision/Recall Conflation

- **Target Document & Section:**  
  [`docs/research_results/01_grounding_quality_results.md`](01_grounding_quality_results.md) (§4), [`docs/research_results/04_integrated_experimental_results.md`](04_integrated_experimental_results.md) (§2, §4)
- **Evidence Inspected:**  
  [`outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json`](../../outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json) and `backend/analysis/grounding_quality_evaluator.py`.
- **Analysis:**  
  The Grounding Quality experiment measures the deterministic validator's execution across 28 synthetic ticket drafts. It computes `verification_pass_rate` (92.9%), `needs_revision_rate` (7.1%), and violation distributions. Because drafts were not annotated with separate binary ground-truth labels (no true-positive vs false-positive draft classification labels), computing classification "precision" or "recall" for the validator gate is methodologically invalid. Any mention of "precision/recall" in connection with Grounding Quality represents metric conflation.
- **Correction Applied:**  
  1. Verified that neither `precision` nor `recall` appears in the metric tables of `01_grounding_quality_results.md`.
  2. Added an explicit prohibitive note in `01_grounding_quality_results.md` (§4):  
     > *"Not a Measure of Classification Precision/Recall: The Grounding Quality experiment measures the deterministic validator's pass rate (92.9%) and contract violation interception rate (7.1%) on generated drafts; it does not compute classification precision or recall, as drafts are not annotated against independent empirical binary ground-truth labels."*
  3. Replaced colloquial mentions of "improves precision" in `04_integrated_experimental_results.md` with "reduces false-positive alerts on tested controls".
- **Resolution Status:** **FIXED**

---

### Criterion 6: Replacement of Residual Absolute Scientific Claims

- **Target Document & Section:**  
  [`docs/research_results/05_thesis_results_interpretation.md`](05_thesis_results_interpretation.md) (§2, §5, §6), [`docs/research_results/04_integrated_experimental_results.md`](04_integrated_experimental_results.md) (§2, §4), [`docs/research_results/01_grounding_quality_results.md`](01_grounding_quality_results.md) (§4)
- **Evidence Inspected:**  
  Full text search for unqualified claims ("structurally necessary", "guarantees", "universal", "indispensable").
- **Corrections Applied:**  
  1. *`05_thesis_results_interpretation.md` (§2):* Replaced *"is structurally necessary"* with *"within the evaluated architecture, inserting a deterministic grounding gate between LLM generation and Sigma rule compilation serves as an effective mechanism to intercept ungrounded telemetry sources that satisfy JSON schema validation."*
  2. *`05_thesis_results_interpretation.md` (§5 Construct Validity):* Replaced *"guarantees that an observable is grounded"* with *"establishes that an observable satisfies the defined grounding constraints relative to the input CTI ticket."*
  3. *`05_thesis_results_interpretation.md` (§6 Claim 5):* Replaced *"does not guarantee output invariance"* with *"does not yield identical model outputs across independent calls under identical frozen contexts."*
  4. *`04_integrated_experimental_results.md` (§2 Finding 1):* Replaced *"guarantees well-formed JSON"* with *"ensures well-formed JSON conforming to the schema specification."*
  5. *`04_integrated_experimental_results.md` (§4 Construct Validity):* Replaced *"guarantees traceability"* with *"provides deterministic structural traceability against the ticket context."*
  6. *`01_grounding_quality_results.md` (§4):* Replaced *"Absolute Anti-Hallucination Guarantee"* with *"Absence of Universal Anti-Hallucination Guarantees."*
- **Resolution Status:** **FIXED & BOUNDED**

---

### Criterion 7: Exact Representation of Approved Thesis Title and System Name

- **Target Document & Section:**  
  [`docs/research_results/05_thesis_results_interpretation.md`](05_thesis_results_interpretation.md), [`docs/research_results/06_final_scientific_consistency_audit.md`](06_final_scientific_consistency_audit.md), [`docs/research_results/07_final_targeted_audit_closure.md`](07_final_targeted_audit_closure.md)
- **Approved Vietnamese Thesis Title:**  
  > **"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"**
- **System Designation:**  
  > **SigmaGen** (LLM-Assisted CTI Analysis and Detection Engineering Framework)
- **Correction Applied:**  
  Embedded the verbatim Vietnamese thesis title and SigmaGen system name as the authoritative header across all thesis synthesis and audit documents.
- **Resolution Status:** **VERIFIED & STANDARDIZED**

---

## 3. Summary of Applied File Modifications

| File Path | Modifications Applied |
|---|---|
| [`docs/research_results/01_grounding_quality_results.md`](01_grounding_quality_results.md) | Added explicit note confirming absence of precision/recall metrics; replaced "Absolute Anti-Hallucination Guarantee" heading with "Absence of Universal Anti-Hallucination Guarantees". |
| [`docs/research_results/02_llm_stability_results.md`](02_llm_stability_results.md) | Added *Token Accounting Verification & Discrepancy Analysis* explaining that API `totalTokenCount` ($9,524.8$) includes server-side reasoning/schema tokens beyond `promptTokenCount` ($5,980.3$) and `candidatesTokenCount` ($877.8$); documented that raw nested metadata was not serialized. |
| [`docs/research_results/04_integrated_experimental_results.md`](04_integrated_experimental_results.md) | Replaced unqualified "guarantees" with bounded assertions in Finding 1 and Construct Validity; replaced colloquial "improves precision" with "reduces false-positive alerts on tested controls". |
| [`docs/research_results/05_thesis_results_interpretation.md`](05_thesis_results_interpretation.md) | Added approved thesis title header; replaced counterfactual claim ("would have compiled into deployable rules") with observed factual statement; replaced "structurally necessary" and unqualified "guarantees" with bounded academic phrasing. |
| [`docs/research_results/06_final_scientific_consistency_audit.md`](06_final_scientific_consistency_audit.md) | Added approved thesis title header; updated Executive Summary to distinguish documentation resolution (0 discrepancies) from research limitations; expanded Contradiction Register to all 14 itemized issues (REG-01 to REG-05, OVC-01 to OVC-06, MET-01 to MET-03); detailed historical semantic exposure on Cases 01–03 and its impact on experimental claims; set verdict banner to `READY WITH DOCUMENTED LIMITATIONS`. |
| [`docs/research_results/07_final_targeted_audit_closure.md`](07_final_targeted_audit_closure.md) | Created this definitive closure report summarizing all 7 criteria, evidence inspected, corrections applied, diff summary, and final readiness verdict. |

---

## 4. Final Scientific Readiness Verdict

Following the targeted follow-up review, all textual contradictions, counterfactual assertions, and unqualified claims have been removed, and complete mathematical traceability has been established against frozen raw artifacts. However, because real-world empirical constraints—specifically historical developer semantic exposure on development Cases 01–03, Free Tier API quota limits, and bounded telemetry fixtures—are active methodological boundaries that must be documented in the thesis, the final authoritative verdict is:

```text
========================================================================================
FINAL THESIS EVIDENCE AUDIT VERDICT:
READY WITH DOCUMENTED LIMITATIONS
========================================================================================
```

### Guidance for Thesis Drafting (Chapters IV and V)
1. **Chapter IV (Results):** Present empirical metrics strictly as recorded in the raw artifacts (Grounding Pass Rate = 92.9%, Gemini Live Verified Rate = 11.1%, Behavioral Variant Recall = 75.0%, Hard Negative FPR = 0.0%). Do not report precision/recall for Grounding Quality. Reference the token discrepancy as an observed Gemini API `usageMetadata` characteristic.
2. **Chapter V (Discussion & Threats to Validity):** Acknowledge that while physical quarantine resolved file-level leakage, historical semantic exposure on Cases 01–03 remains a methodological constraint that informs the interpretation of baseline comparisons. Do not claim zero-shot generalizability on Cases 01–03 without explicitly citing this limitation.
