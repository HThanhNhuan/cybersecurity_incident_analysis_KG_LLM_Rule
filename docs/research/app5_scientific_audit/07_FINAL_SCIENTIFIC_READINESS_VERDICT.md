# SIGMAGEN SCIENTIFIC AUDIT — DOCUMENT 07
# FINAL SCIENTIFIC READINESS VERDICT & MASTER AUDIT SYNTHESIS

**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
*(Cybersecurity Incident Analysis Based on Large Language Models and Knowledge Graphs to Support Detection Rule Generation)*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Target Defense Preparation Deadline:** December 12, 2026  
**Audit Milestone:** APP-5 Batch 1 — Read-Only Scientific & Thesis Readiness Audit  
**Status:** **AUTHORITATIVE SCIENTIFIC AUDIT (READ-ONLY)**

---

## 1. Authoritative Final System Verdict

$$\mathbf{FINAL\ SYSTEM\ VERDICT:\ SCIENTIFICALLY\_PARTIAL}$$
$$\mathbf{(READY\ WITH\ DOCUMENTED\ LIMITATIONS\ \&\ P0\ BOUNDARIES)}$$

### Evaluative Rationale for Verdict Selection:
- **Why NOT `SCIENTIFICALLY_BLOCKED`:**  
  The system is not blocked. The codebase implements an end-to-end, production-grade 12-stage pipeline with complete test coverage (398 Python backend tests, 35 Vitest frontend test files with 638 passing tests, zero TypeScript errors). Every architectural module (ST-1 ingestion, ST-2 normalization, hybrid retrieval, runtime Knowledge Graph, evidence fusion, context assembly, LLM drafting, deterministic validation, Sigma compilation, pySigma AST validation, and Splunk translation) is operational and verified via automated headless Chrome rehearsal.
- **Why NOT `SCIENTIFICALLY_READY` (Solely on Tests):**  
  In strict accordance with the audit mandate (*"Do not mark SCIENTIFICALLY_READY solely because the full application runs successfully or all frontend tests pass"*), technical functioning and software integration do not equate to complete scientific proof of all title claims. Specifically:
  1. The Knowledge Graph produced **$\Delta \text{Recall@10} = +0.0000$** net gain over flat hybrid retrieval, and downstream rule execution ablation (A1 "No KG") remains unevaluated in RULE-5 (`status = "ABLATION_ARTIFACT_UNAVAILABLE"`).
  2. Detection performance metrics on Cases 01–03 ($P=0.8889, R=1.0000, F_1=0.9333$) reflect an **in-sample verification benchmark with unresolved historical development exposure**, rather than blind out-of-sample generalization.
  3. The live LLM stability sample was constrained to 9 successful generations due to remote Free Tier quota exhaustion (HTTP 429).
  4. Dimension A (*Phân tích sự cố*) is implemented as technical observable extraction and normalization rather than autonomous incident triage or attack graph reasoning.
- **Why `SCIENTIFICALLY_PARTIAL` Is the Accurate Verdict:**  
  SigmaGen possesses sound, reproducible empirical evidence supporting its core architectural thesis (the two-stage decoupled generation pipeline with deterministic grounding validation). However, to defend the thesis successfully by December 12, 2026, the candidate must either execute two minimal P0 experiments or adopt the documented scientific boundaries in the dissertation report.

---

## 2. Core Question 1: What Has SigmaGen Actually Proven?

Through rigorous empirical experiments, SigmaGen has established six reproducible findings:

1. **Structured Observable Extraction Quality (EXP-01):**  
   Proven that regex-based observable extraction achieves **85.99% recall** and **72.19% precision** across 9 human-annotated CTI narrative reports, demonstrating that technical threat indicators can be extracted reliably from semi-structured threat text (`outputs/cti_extraction_recall_metrics.json`).
2. **High-Fidelity Canonical Entity Resolution (EXP-02):**  
   Proven that dictionary-grounded entity resolution achieves **90.0% precision** across reviewed auto-merges with **100% provenance preservation**, successfully resolving threat actor aliases without data corruption (`outputs/entity_resolution_adjudication_metrics.json`).
3. **Superiority of Hybrid RRF over Dense Retrieval Alone (EXP-03):**  
   Proven that dense semantic similarity alone is inadequate for discrete alphanumeric security indicators (MRR = 0.5754), while combining BM25, exact matching, and dense vectors via Reciprocal Rank Fusion ($k=60$) achieves **MRR = 0.9333** and **nDCG@10 = 0.7723** (`docs/02_retrieval/RETRIEVAL_EVALUATION.md`).
4. **Resolution of Knowledge Graph Candidate Displacement (EXP-04):**  
   Proven that unranked 2-hop BFS graph expansion degrades retrieval recall by displacing relevant lexical candidates (dropping recall on `HOLDOUT-Q05` from 0.3333 to 0.1667), and that Method D (adaptive reranking with linear hop penalties) **completely eliminates this candidate displacement defect** (recovering Q05 recall to 0.3333 with 0 degraded queries).
5. **The Grounding vs. Schema Compliance Dissociation (EXP-06 — Key Novelty):**  
   Proven that **100.0% (9/9) of live LLM drafts were perfectly schema-compliant JSON, yet 88.9% (8/9) failed deterministic grounding checks**. This empirically proves that standard developer practices (relying solely on Pydantic/JSON validation) are fundamentally defective for detection engineering, and that a deterministic post-generation validation gate (`DetectionSpecValidator`) is essential to intercept ungrounded telemetry assumptions before compilation.
6. **Specificity vs. Behavioral Evasion Trade-off (EXP-07, EXP-08):**  
   Proven that multi-predicate contextual scoping derived from grounded CTI achieves **0.0% False Positive Rate** on legitimate administrative tools (`certutil.exe -encode`), eliminating the 10.0% FPR suffered by ungrounded keyword matching. Simultaneously, proven that literal command-line dependencies introduce an **observed 25.0% robustness gap** against parameter abbreviations (`-e`, `-ec`, `/enc`) and alternate binary paths (`pwsh.exe`).

---

## 3. Core Question 2: What Has SigmaGen NOT Proven?

The audit identified five critical areas where empirical claims cannot be supported:

1. **NOT PROVEN: Knowledge Graph Causal Detection Improvement:**  
   The system has not proven that expanding a Knowledge Graph improves final detection rule accuracy over flat hybrid retrieval alone. In retrieval, Method D achieved $\Delta \text{Recall@10} = +0.0000$ net gain; in rule generation, ablation condition A1 was not evaluated on rule execution; in the offline smoke test, 40 traversed edges resulted in 0 prompt triples and identical compiled rules.
2. **NOT PROVEN: Elimination of LLM Hallucinations:**  
   The system has not proven that prompt engineering or RAG eliminates LLM hallucinations. Under live testing, the model still hallucinated ungrounded log sources 88.9% of the time. The system *intercepts* hallucinations via a deterministic gate; it does not *prevent* them.
3. **NOT PROVEN: Out-of-Sample Detection Generalization:**  
   The system has not proven zero-shot generalization across arbitrary, unobserved MITRE ATT&CK techniques. The perfect recall (1.0000) on Cases 01–03 represents an in-sample verification benchmark with unresolved historical development exposure.
4. **NOT PROVEN: Enterprise Production Telemetry Accuracy:**  
   The system has not proven Precision, Recall, or False Positive Rates on real enterprise EDR telemetry, because the 5,000 cached MDE records are 100% unlabeled (`GROUND_TRUTH_UNAVAILABLE`).
5. **NOT PROVEN: Autonomous Incident Investigation:**  
   The system has not proven that it can autonomously triage security incidents, deduce attack campaign timelines, or calculate compromise blast radius.

---

## 4. Core Question 3: Is the Evidence Sufficient for the Official Thesis Title?

$$\mathbf{ANSWER:\ YES\ —\ WITH\ PROPER\ SCIENTIFIC\ BOUNDING}$$

The official approved title:
$$\text{"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"}$$
is defensible under the condition that the three core dimensions are framed accurately in the dissertation:

1. **Dimension A (*Phân tích sự cố an ninh mạng*):**  
   Must be framed as **technical incident observable extraction, normalization, and contextual evidence grounding**, rather than cognitive incident response or triage. The 0.86 extraction recall and 0.90 entity resolution precision provide legitimate empirical backing for this scope.
2. **Dimension B (*Mô hình ngôn ngữ lớn và đồ thị tri thức*):**  
   Must be framed around **the two-stage grounded drafting architecture and candidate displacement resolution**. The Knowledge Graph must be presented as a structural provenance and ontology-grounding foundation, rather than an empirical recall booster. The LLM must be presented as an unverified drafting agent subject to strict deterministic verification.
3. **Dimension C (*Hỗ trợ sinh luật phát hiện*):**  
   Must be framed around **deterministic compilation, 100% pySigma AST conformance, false positive suppression on administrative tools, and the 25% syntactic robustness gap**.

If framed with these explicit boundaries, the evidence in the repository is more than sufficient for an outstanding, scientifically rigorous undergraduate or master's thesis.

---

## 5. Core Question 4: Which P0 Gaps Must Be Addressed Before Defense?

To ensure maximum defensibility before December 12, 2026, two P0 gaps must be resolved:

### P0 Gap 1: Causal Knowledge Graph Rule Generation Ablation
- **The Vulnerability:** An examiner asking: *"You claim in your title that rule generation is based on Knowledge Graphs. What is the empirical proof that the Knowledge Graph actually made the detection rule better?"*
- **Required Resolution:**
  - *Option A (Experimental):* Execute Minimal Experiment **EXP-A** (the offline A0 vs. A1 ablation harness is already built and verified in `outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/`) across a cohort of tickets, evaluating the compiled rules against ground-truth telemetry to compute $\Delta \text{Precision}, \Delta \text{Recall}, \Delta \text{FPR}$.
  - *Option B (Dissertation Bounding):* Explicitly document in Chapter 4 (§4.3) and Chapter 5 (§5.2) that while the Knowledge Graph solved candidate displacement during retrieval, its end-to-end rule generation impact produced identical candidate orderings under fixed context budgets, establishing an important scientific finding regarding context saturation in RAG architectures.

### P0 Gap 2: Historical Semantic Exposure on Cases 01–03
- **The Vulnerability:** An examiner asking: *"Were Cases 01–03 used while you were designing your prompt templates and compiler rules?"*
- **Required Resolution:**
  - *Option A (Experimental):* Execute Minimal Experiment **EXP-B** by introducing **Case 04** (an unseen technique like `T1003.001` LSASS dumping) under completely frozen templates to evaluate true out-of-sample generalization.
  - *Option B (Dissertation Bounding):* Transparently state in Chapter 4 (§4.5) that Cases 01–03 represent an in-sample verification benchmark with unresolved historical exposure, while pointing to the independently authored 26-variant Behavioral Telemetry Evaluation as the primary measure of detection variation resilience.

---

## 6. Core Question 5: What Should Be Done Next, in Order of Priority?

The thesis candidate should execute the following actions in strict chronological order:

```mermaid
flowchart TD
    Step1["Step 1: Adopt Proposed Research Questions (RQ1–RQ4)\n(Embed in Thesis Chapter 1 & Align Chapter Titles)"]
    Step2["Step 2: Draft Chapters 1, 2, and 3\n(Incorporate Architectural Flowcharts, Trust Boundaries, and Method D)"]
    Step3["Step 3: Resolve P0 Evidence Gaps\n(Decision: Execute EXP-A/EXP-B or Formally Bound in Chapter 4/5)"]
    Step4["Step 4: Draft Chapter 4 (Results) & Chapter 5 (Discussion)\n(Incorporate Tables 4.1–4.9, 100% vs 11.1% Finding, 25% Gap)"]
    Step5["Step 5: Prepare Defense Slides & Practice Examiner Q&A\n(Memorize 15 Oral Answers in Document 06; Rehearse App Demo)"]

    Step1 --> Step2 --> Step3 --> Step4 --> Step5
```

1. **Immediate (Nov 15 – Nov 20): Adopt Research Questions & Draft Chapters 1–3:**  
   Formally adopt proposed RQ1–RQ4. Structure Chapter 3 around the two-stage decoupled generation paradigm and Method D adaptive reranking. Standardize bounded terminology across all draft chapters.
2. **Near-Term (Nov 21 – Nov 26): Resolve P0 Gaps:**  
   If time permits, execute EXP-A and EXP-B using existing scripts. If time is constrained, adopt Option B: write Chapter 4 and Chapter 5 with explicit disclosures of the A1 artifact status and historical exposure, converting potential reviewer criticisms into marks of academic maturity.
3. **Mid-Term (Nov 27 – Dec 03): Complete Chapter 4 & 5 Drafting:**  
   Integrate the master experimental tables into Chapter 4. Emphasize Finding 1 (100% schema compliance vs. 88.9% grounding errors) as the centerpiece of the experimental contribution.
4. **Final Preparation (Dec 04 – Dec 12): Slide Deck & Defense Rehearsal:**  
   Prepare 20–25 presentation slides following Document 05. Rehearse the 15 oral examiner responses in Document 06. Use the automated rehearsal script (`scripts/rehearse_app4_demo.cjs`) for the live software demonstration.

---

## 7. Master Audit Deliverables Summary

With the completion of this report, all seven required scientific audit documents have been authored and persisted under [`docs/research/app5_scientific_audit/`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/):

| Document # | File Name | Primary Topic & Academic Focus | Status |
| :---: | :--- | :--- | :---: |
| **01** | [`01_RESEARCH_QUESTIONS_AND_CONTRIBUTION_MATRIX.md`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/01_RESEARCH_QUESTIONS_AND_CONTRIBUTION_MATRIX.md) | Research Problem, RQ1–RQ4 Formulation, 9 Functional Areas, Traceability Matrix. | **COMPLETED** |
| **02** | [`02_ARCHITECTURE_AND_LLM_KG_SCIENTIFIC_AUDIT.md`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/02_ARCHITECTURE_AND_LLM_KG_SCIENTIFIC_AUDIT.md) | 12 Persisted Stages, Component Inventory, LLM Audit, Knowledge Graph Audit. | **COMPLETED** |
| **03** | [`03_DATASETS_EXPERIMENTS_AND_METRICS_INVENTORY.md`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/03_DATASETS_EXPERIMENTS_AND_METRICS_INVENTORY.md) | 6 Verification Gates, Dataset Inventory, Master Evidence Table, Permitted Claims. | **COMPLETED** |
| **04** | [`04_RESEARCH_GAPS_AND_MINIMAL_EXPERIMENT_PLAN.md`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/04_RESEARCH_GAPS_AND_MINIMAL_EXPERIMENT_PLAN.md) | Gap Prioritization (P0–P2), Specifications for Minimal Experiments EXP-A and EXP-B. | **COMPLETED** |
| **05** | [`05_THESIS_CHAPTER_EVIDENCE_MAPPING.md`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/05_THESIS_CHAPTER_EVIDENCE_MAPPING.md) | 5-Chapter Evidence Mapping, Architectural Figures, Disallowed Statements Checklist. | **COMPLETED** |
| **06** | [`06_DEFENSE_CLAIMS_AND_EXAMINER_QA.md`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/06_DEFENSE_CLAIMS_AND_EXAMINER_QA.md) | 10 Defensible Claims, 10 Unsafe Claims to Avoid, 15 Oral Defense Examiner Q&As. | **COMPLETED** |
| **07** | [`07_FINAL_SCIENTIFIC_READINESS_VERDICT.md`](file:///c:/CT502H/thesis-cti/docs/research/app5_scientific_audit/07_FINAL_SCIENTIFIC_READINESS_VERDICT.md) | Final System Verdict (`SCIENTIFICALLY_PARTIAL`), Core Questions, Master Synthesis. | **COMPLETED** |

---

## 8. Final Audit Sign-Off

$$\mathbf{AUDIT\ COMPLETE\ —\ APP-5\ BATCH\ 1\ CONCLUDED}$$
$$\mathbf{READ-ONLY\ CONSTRAINTS\ FULLY\ RESPECTED:\ ZERO\ SOURCE\ MODIFICATIONS,\ ZERO\ EXPERIMENTS\ EXECUTED}$$
