# SIGMAGEN SCIENTIFIC AUDIT — DOCUMENT 05
# THESIS CHAPTER EVIDENCE MAPPING & DEFENSE STRUCTURE

**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
*(Cybersecurity Incident Analysis Based on Large Language Models and Knowledge Graphs to Support Detection Rule Generation)*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Audit Milestone:** APP-5 Batch 1 — Read-Only Scientific & Thesis Readiness Audit  
**Status:** **AUTHORITATIVE SCIENTIFIC AUDIT (READ-ONLY)**

---

## 1. Thesis Structure Overview

The following evidence-to-chapter mapping is designed for a standard five-chapter undergraduate/master's computing thesis.  
> *Note on Institutional Headings:* This chapter organization represents a proposed, academically rigorous structure aligned with international and Vietnamese university standards. It is a proposed organization rather than a claim that the university mandates these exact chapter titles.

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ PROPOSED 5-CHAPTER THESIS ARCHITECTURE                                                          │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Chapter 1: Introduction (Mở đầu)                                                                │
│   - Context, Problem Statement, Objectives, Scope, and Proposed Research Questions (RQ1–RQ4).   │
│                                                                                                 │
│ Chapter 2: Theoretical Background & Related Work (Cơ sở lý thuyết và Tổng quan)                │
│   - CTI Engineering, MITRE ATT&CK, Knowledge Graphs, LLM Grounding, and Sigma Detection Rules.  │
│                                                                                                 │
│ Chapter 3: System Analysis & Proposed Methodology (Phân tích hệ thống và Phương pháp)           │
│   - Decoupled Two-Stage Architecture, KG Reranking (Method D), and Deterministic Validation.    │
│                                                                                                 │
│ Chapter 4: Implementation, Experiments & Results (Cài đặt, Thực nghiệm và Đánh giá)             │
│   - Evaluation Setup, Grounding Quality, LLM Stability, Detection Benchmarks, and Robustness.   │
│                                                                                                 │
│ Chapter 5: Conclusions, Limitations & Future Work (Kết luận, Hạn chế và Hướng phát triển)       │
│   - Summary of Proven Contributions, Threats to Validity, and Open Research Directions.        │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Chapter-by-Chapter Evidence & Artifact Mapping

### Chapter 1: Introduction (*Mở đầu*)

- **Primary Academic Purpose:** Establish the operational crisis in detection engineering, formulate the research problem, define scope boundaries, and present the four proposed research questions.
- **Required Explanations:**
  - Modern SOC alert fatigue and the challenge of translating unstructured CTI into actionable detection rules.
  - The "Pyramid of Pain": why ephemeral IOC matching fails and why procedural TTP detection is required.
  - The risk of LLM hallucinations in security engineering (syntax errors, invented telemetry fields).
  - Scope Demarcation: Define *"Phân tích sự cố"* as structured technical observable extraction, normalization, and contextual grounding, explicitly distinguishing it from autonomous cognitive incident investigation.
- **Architectural & Conceptual Figures:**
  - Figure 1.1: Operational Detection Engineering Bottleneck (CTI $\rightarrow$ Analyst $\rightarrow$ SIEM Rule).
  - Figure 1.2: High-Level Conceptual Overview of SigmaGen (Tickets $\rightarrow$ KG + LLM $\rightarrow$ Validator $\rightarrow$ Sigma).
- **Core Reference Datasets:**
  - CTI-REALM benchmark overview ([`docs/01_data/DATA_SOURCES.md`](file:///c:/CT502H/thesis-cti/docs/01_data/DATA_SOURCES.md)).
  - MITRE Enterprise ATT&CK v19.2 taxonomy metrics.
- **Supporting Documentation Source:**
  - [`docs/README.md`](file:///c:/CT502H/thesis-cti/docs/README.md)
  - [`docs/research_assessment/05_RESEARCH_QUESTIONS_AND_CONTRIBUTIONS.md`](file:///c:/CT502H/thesis-cti/docs/research_assessment/05_RESEARCH_QUESTIONS_AND_CONTRIBUTIONS.md)
- **Known Limitations to Acknowledge Upfront:**
  - In-sample development exposure on historical Cases 01–03.
  - Absence of ground-truth labels on raw enterprise MDE telemetry.

---

### Chapter 2: Theoretical Background & Related Work (*Cơ sở lý thuyết và Tổng quan*)

- **Primary Academic Purpose:** Provide theoretical grounding in cyber threat intelligence, Knowledge Graphs, generative AI, and detection rule specifications.
- **Required Explanations:**
  - **CTI Taxonomies & STIX 2.1:** Objects, relationships, observable types, and threat actor aliases.
  - **Knowledge Graphs in Cybersecurity:** Typed property graphs, entity resolution, and the candidate displacement challenge in unranked graph traversal.
  - **Large Language Models for Code & Rule Synthesis:** In-context learning, prompt hardening, structured outputs (Pydantic / JSON schema), and greedy decoding ($T=0.0$).
  - **Sigma Rule Ecosystem & SIEM Transpilation:** Sigma standard v2, condition syntax, pySigma AST architecture, and multi-backend transpilation (Splunk SPL).
  - **Related Work Comparison:** Existing literature on automated rule generation (e.g. naive LLM prompt-to-Sigma tools, commercial threat intelligence platforms) highlighting their lack of deterministic grounding validation.
- **Figures & Schemas:**
  - Figure 2.1: STIX 2.1 Domain Object Relationship Meta-Model.
  - Figure 2.2: pySigma Abstract Syntax Tree (AST) Parsing and Backend Conversion Lifecycle.
- **Supporting Documentation Source:**
  - [`docs/01_data/ENTITY_RESOLUTION.md`](file:///c:/CT502H/thesis-cti/docs/01_data/ENTITY_RESOLUTION.md)
  - [`docs/03_knowledge_graph/KG_FOUNDATION.md`](file:///c:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_FOUNDATION.md)
  - [`docs/07_rule_generation/RULE1_SIGMA_GENERATION.md`](file:///c:/CT502H/thesis-cti/docs/07_rule_generation/RULE1_SIGMA_GENERATION.md)
  - [`docs/07_rule_generation/RULE2_SIGMA_CONFORMANCE.md`](file:///c:/CT502H/thesis-cti/docs/07_rule_generation/RULE2_SIGMA_CONFORMANCE.md)

---

### Chapter 3: System Analysis, Research Methodology & Design (*Phân tích hệ thống và Phương pháp*)

- **Primary Academic Purpose:** Present the formal mathematical and architectural design of the SigmaGen pipeline, detailing algorithms and fail-closed invariants.
- **Required Explanations:**
  - **Two-Stage Decoupled Generation Paradigm:** Why LLMs should synthesize an intermediate structured Detection Specification (`LLMDetectionSpecificationDraft`) rather than raw Sigma YAML text.
  - **ST-1 & ST-2 Ticket Grounding:** Observable extraction (10 types), defanging, and anti-leakage invariants (`attack_ids=[]`, `canonical_ids=[]`).
  - **Hybrid CTI Retrieval:** Dual-encoder dense vector + BM25 lexical fusion via Reciprocal Rank Fusion ($k=60$).
  - **Knowledge Graph Traversal & Joint Reranking (Method D):** Mathematical formulation of `GraphCandidateScorer` with linear hop penalty:
    $$S_{\text{graph}}(c) = \text{clamp}\left( 0.40 \cdot S_{\text{query}} + 0.35 \cdot S_{\text{seed}} + 0.25 \cdot P_{\text{relation}} - 0.15 \cdot \max(0, \text{hops} - 1), 0, 1 \right)$$
  - **Candidate Displacement Elimination:** How `JointCandidateReranker` pools flat and graph candidates, solving the `HOLDOUT-Q05` degradation.
  - **Context Budget Hardening:** Fail-closed character capping (`max_context_chars = 12,000`).
  - **Deterministic Validator (`DetectionSpecValidator`):** Formal definition of the 8 validation dimensions (ATT&CK grounding, observable citation consistency, valid log source taxonomies, field-operator semantic matrix, anti-leakage guards).
  - **Deterministic Sigma Compiler (`DeterministicSigmaCompiler`):** Mathematical transformation from validated specification AST to standard Sigma YAML.
- **Architectural & Workflow Figures:**
  - Figure 3.1: Canonical 12-Stage Pipeline Flowchart (Stages 1 through 12).
  - Figure 3.2: Method D Adaptive Graph Traversal and Joint Reranking Flowchart.
  - Figure 3.3: Two-Stage Trust Boundary: LLM Draft $\rightarrow$ Validator Gate $\rightarrow$ Compiler.
- **Algorithm Pseudo-Code Blocks:**
  - Algorithm 3.1: Adaptive Graph Expansion & Joint Candidate Reranking.
  - Algorithm 3.2: Deterministic Detection Specification Grounding Validation.
- **Supporting Documentation Source:**
  - [`docs/00_project_status/ARCHITECTURE.md`](file:///c:/CT502H/thesis-cti/docs/00_project_status/ARCHITECTURE.md)
  - [`docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md`](file:///c:/CT502H/thesis-cti/docs/03_knowledge_graph/KG_ADAPTIVE_RERANKING.md)
  - [`docs/06_llm/LLM1_DETECTION_SPEC.md`](file:///c:/CT502H/thesis-cti/docs/06_llm/LLM1_DETECTION_SPEC.md)
  - [`docs/06_llm/LLM1_CONTEXT_HARDENING.md`](file:///c:/CT502H/thesis-cti/docs/06_llm/LLM1_CONTEXT_HARDENING.md)

---

### Chapter 4: Implementation, Experiments & Results (*Cài đặt, Thực nghiệm và Đánh giá*)

- **Primary Academic Purpose:** Present empirical findings across all evaluation phases with mathematical precision and full reproducibility.
- **Structure of Chapter 4 Sub-Sections:**

#### 4.1 Implementation Overview
- Tech Stack: Python 3.11, FastAPI, SQLAlchemy (SQLite), Pydantic v2, pySigma, Vue 3, Vite, TailwindCSS.
- Verified test suite: 398 Python backend regression tests passed; 35 Vitest frontend test files (638 tests) passed.

#### 4.2 CTI Extraction & Entity Resolution Evaluation (EXP-01, EXP-02)
- Table 4.1: CTI Observable Extraction Metrics on 9 reports (Micro Unique: $P=0.7219, R=0.8599, F_1=0.7849$).
- Table 4.2: Canonical Entity Resolution Precision across 30 auto-merges ($90.0\%$, 23/23 provenance preserved).

#### 4.3 Retrieval & Knowledge Graph Evaluation (EXP-03, EXP-04)
- Table 4.3: Comparative Retrieval Evaluation across Methods A–F on 10 holdout queries (Hybrid RRF: MRR=0.9333, nDCG@10=0.7723).
- Table 4.4: Knowledge Graph Expansion Methods A–D comparison on 10 holdout queries.
- Analysis of Candidate Displacement on `HOLDOUT-Q05`: Method B degraded recall (0.3333 to 0.1667); Method D restored recall (0.3333, 0 degraded queries).
- Honest Reporting of Net Gain: $\Delta \text{Recall@10} = +0.0000$ over Flat-RRF.

#### 4.4 LLM Generation Stability & Grounding Quality (EXP-05, EXP-06)
- Table 4.5: Deterministic Validator Coverage on Controlled Cohort ($N=28$, 92.9% pass rate, 2 intercepted violations).
- Table 4.6: Live Gemini Pilot Stability Results ($N=15$ attempts, 9 successes on `gemini-3.6-flash`, $T=0.0$).
- **Key Finding 1:** 100.0% schema validity coexists with an 88.9% grounding failure rate (8 ungrounded log source services, 1 operator error intercepted).
- **Key Finding 2:** Field Jaccard = 1.000, but Selection Values Jaccard = 0.533 and Log Source Agreement = 45.0% under greedy decoding.
- Latency & Token Usage Analysis: Mean generation latency = 29.0s; token accounting discrepancy analysis (Gemini `totalTokenCount` includes server-side reasoning overhead).

#### 4.5 Detection Benchmark & Baseline Comparisons (EXP-07)
- Table 4.7: RULE-5 Controlled Ground-Truth Benchmark Results across Cases 01–03 ($N=15$ events).
  - Case 01 (PowerShell): $P=1.0000, R=1.0000, F_1=1.0000, \text{FPR}=0.0000$.
  - Case 02 (Scheduled Task): $P=0.6667, R=1.0000, F_1=0.8000, \text{FPR}=0.3333$ (Office CTR trigger).
  - Case 03 (Network C2): $P=1.0000, R=1.0000, F_1=1.0000, \text{FPR}=0.0000$.
  - Macro Averages: **$P=0.8889, R=1.0000, F_1=0.9333, \text{FPR}=0.1111$**.
- Table 4.8: Comparative Benchmarking vs. Baseline A (Minimal IOC: FPR=1.0 on tasks), Baseline B (Ungrounded Ticket), and Baseline C (SigmaHQ).
- Leakage Audit Disclosure: Direct identifier contamination NOT DETECTED; semantic historical exposure conservatively reported as `UNRESOLVED`.

#### 4.6 Executable Predicate Behavioral Robustness Evaluation (EXP-08)
- Table 4.9: Robustness Replay Results across 26 telemetry variants for `case_01_powershell_encoded`.
  - Overall Variant Recall: **75.0%** (12 / 16).
  - Hard Negative FPR: **0.0%** (0 / 10).
  - **Observed Robustness Gap: 25.0%** (Missed `-e`, `-ec`, `/enc`, `pwsh.exe`).
  - Casing/Whitespace Recall: 100.0% (4/4); Payload Variation Recall: 100.0% (4/4).
  - Syntax Variation Recall: 25.0% (1/4).
- Analysis: Contextual multi-predicate scoping eliminates false positives on legitimate utilities, but literal CLI option dependencies introduce evasion vulnerability.

---

### Chapter 5: Conclusions, Limitations & Future Work (*Kết luận, Hạn chế và Hướng phát triển*)

- **Primary Academic Purpose:** Synthesize proven scientific contributions, provide transparent threat-to-validity disclosures, and outline concrete future research.
- **Proven Contributions to Summarize:**
  1. A functioning, production-quality 12-stage CTI-to-Sigma generation architecture.
  2. Proof that intermediate structured specifications and deterministic grounding validation are essential to prevent LLM hallucinations from compiling into deployable rules.
  3. Resolution of Knowledge Graph candidate displacement via adaptive joint reranking (Method D).
  4. Empirical demonstration that multi-predicate contextual scoping eliminates keyword false positives on administrative controls.
- **Honest Limitations to Document:**
  1. *Knowledge Graph Net Recall:* KG traversal produced zero net recall gain over flat hybrid retrieval on the reference set ($\Delta = 0.0000$).
  2. *Historical Semantic Exposure:* Cases 01–03 were development-exposed; perfect benchmark recall represents in-sample verification, not unconstrained zero-shot generalization.
  3. *Unlabeled Enterprise Telemetry:* Real enterprise MDE telemetry is unlabeled; empirical detection metrics could not be computed on raw production data.
  4. *Syntactic Robustness Gap:* 25.0% robustness gap against CLI flag abbreviations.
  5. *Live LLM Provider Bounds:* Quota exhaustion (HTTP 429) bounded the live Gemini sample.
- **Future Research Directions:**
  1. Automated compiler regex expansion to cover CLI flag abbreviations (`-e`, `-ec`, `/enc`).
  2. Multi-model benchmarking across frontier closed models (GPT-4o, Claude 3.5 Sonnet) and open-weight models (Llama 3, DeepSeek).
  3. Dynamic AST transpilation for multi-stage temporal correlation rules.
  4. Integration of semi-supervised labeling for enterprise EDR telemetry streams.

---

## 3. Disallowed Statements Checklist for Thesis Writing

The following table provides an explicit checklist of claims that **MUST NOT** appear in the thesis report or oral presentation:

| Disallowed Claim / Overclaim | Why It Is Scientifically Unsafe | Mandatory Permitted Formulation |
| :--- | :--- | :--- |
| *"The Knowledge Graph significantly improves detection rule accuracy."* | Unproven. Rule ablation A1 was not evaluated on rule execution; KG retrieval produced $\Delta = 0.0000$ net recall gain over flat search. | *"The Knowledge Graph provides formal ontological provenance and eliminates candidate displacement during retrieval."* |
| *"SigmaGen eliminates LLM hallucinations."* | False. Live Gemini pilot showed an 88.9% grounding failure rate. The validator catches hallucinations; it does not prevent them. | *"SigmaGen employs a deterministic validation gate that intercepts LLM hallucinations prior to rule compilation."* |
| *"The system achieves 100% precision and zero false positives in enterprise SOC environments."* | False. Real MDE telemetry is unlabeled; Case 02 exhibited FPR=0.33 on benign administrative tasks. | *"The system demonstrated 0.0% false positive rate on tested benign controls in Cases 01 and 03, while identifying administrative tuning challenges in Case 02."* |
| *"Cases 01–03 prove the system's zero-shot generalization across all cyber attacks."* | False. Cases 01–03 had historical development exposure during prompt template tuning. | *"Cases 01–03 represent an in-sample verification benchmark; detection variation resilience was independently evaluated via 26 behavioral telemetry variants."* |
| *"SigmaGen autonomously analyzes and investigates cyber security incidents."* | Exaggeration. The system extracts observables and builds evidence bundles, but does not perform incident triage or campaign diagnosis. | *"SigmaGen automates the extraction, normalization, and contextual grounding of security incident observables to support detection engineering."* |
