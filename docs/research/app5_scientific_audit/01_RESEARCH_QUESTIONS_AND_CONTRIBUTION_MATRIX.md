# SIGMAGEN SCIENTIFIC AUDIT — DOCUMENT 01
# RESEARCH QUESTIONS & SCIENTIFIC CONTRIBUTION TRACEABILITY MATRIX

**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
*(Cybersecurity Incident Analysis Based on Large Language Models and Knowledge Graphs to Support Detection Rule Generation)*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Target Defense Preparation Deadline:** December 12, 2026  
**Audit Milestone:** APP-5 Batch 1 — Read-Only Scientific & Thesis Readiness Audit  
**Status:** **AUTHORITATIVE SCIENTIFIC AUDIT (READ-ONLY)**

---

## 1. Executive Research Problem Statement & Thesis Title Deconstruction

### 1.1 The Operational Problem in Modern Detection Engineering
Modern Security Operations Centers (SOCs) and detection engineering teams face an acute bottleneck in translating heterogeneous Cyber Threat Intelligence (CTI) reports and security incident tickets into actionable, high-fidelity detection rules. The primary operational failures include:
1. **Unstructured Narrative Ambiguity:** Raw CTI reports mix threat actor narratives with IOC lists, making it difficult to extract concrete procedural telemetry observables without human analyst overhead.
2. **Context Loss & Ephemeral Indicators:** Pure atomic IOCs (such as IP addresses, hashes, or transient drop domains) change rapidly. Rules written solely on ephemeral indicators fail quickly (Pyramid of Pain: Hash/IP vs. TTP).
3. **Keyword Collision & False Alarms:** Naive pattern matching without contextual process image and behavioral scoping triggers false alarms on legitimate administrative utilities (e.g., `certutil.exe -encode`, `OfficeClickToRun.exe /create`, `schtasks.exe`).
4. **LLM Hallucination & Telemetry Fabrication:** While generative Large Language Models (LLMs) can synthesize detection syntax, unrestricted generative models frequently hallucinate invalid telemetry fields, non-existent log sources, unsupported operators, or ungrounded threat actor attributions.
5. **Knowledge Graph Traversal Displacement:** Naive multi-hop graph expansion often introduces tangential entities that displace highly relevant lexical matches under fixed context token budgets.

### 1.2 Title Deconstruction & Scientific Demarcation
The official thesis title:
$$\text{"Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện"}$$
consists of three interrelated research dimensions:

| Title Component | Vietnamese Academic Term | Repository Scope & Real Implementation | What Is Proven vs. What Is Demarcated |
| :--- | :--- | :--- | :--- |
| **Dimension A: Incident Analysis** | *Phân tích sự cố an ninh mạng* | Ingestion of structured security tickets, extraction of technical observables (10 types), defanging, quality gating, and exact grounding against CTI evidence items. | **PROVEN:** High observable extraction recall (0.86) and deterministic normalization.<br>**DEMARCATED:** Does **not** implement autonomous incident response, triage reasoning, attack graph root-cause analysis, or threat actor attribution. |
| **Dimension B: LLMs & Knowledge Graphs** | *Dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức* | Hybrid BM25/Dense retrieval, 15,418-node runtime Knowledge Graph traversal, adaptive candidate reranking (Method D), structured Pydantic drafting, and deterministic grounding gating. | **PROVEN:** KG Method D eliminates candidate displacement. Deterministic validator intercepts 88.9% ungrounded log source drafts from live LLMs.<br>**DEMARCATED:** KG does **not** provide net-new retrieval recall over flat RRF ($\Delta = 0.0000$). No-KG end-to-end detection ablation was not evaluated on rule execution. |
| **Dimension C: Detection Rule Generation** | *Hỗ trợ sinh luật phát hiện* | Two-stage pipeline: LLM produces intermediate `DetectionSpecificationDraft` $\rightarrow$ `DetectionSpecValidator` $\rightarrow$ `DeterministicSigmaCompiler` $\rightarrow$ pySigma AST validation $\rightarrow$ Splunk translation $\rightarrow$ Telemetry replay. | **PROVEN:** 100% pySigma AST valid rules. Multi-predicate scoping eliminates false alarms on tested benign utilities (FPR = 0.0%).<br>**DEMARCATED:** Evaluated on bounded controlled fixtures (15 events) with historical development exposure on Cases 01–03. 25.0% robustness gap against command-line syntax mutations. |

---

## 2. Research Questions Reconstruction

### 2.1 Historical vs. Documented Research Questions
A comprehensive inspection across repository archives, `docs/`, and `tests/` reveals that earlier phases (KG-1 through KG-4B.1, ST-1, EF-1, and LLM-1) were driven by software engineering milestones and localized algorithmic hypotheses rather than formal, pre-registered dissertation-level research questions.

Only one formal research question was historically recorded in documentation:
- **Phase RULE-5 Documentation ([`docs/08_evaluation/RULE5_EXPERIMENTAL_RULE_EVALUATION.md`](file:///c:/CT502H/thesis-cti/docs/08_evaluation/RULE5_EXPERIMENTAL_RULE_EVALUATION.md) §1):**
  > *"How accurately and usefully do the generated detection rules identify malicious versus benign activity under a controlled ground-truth evaluation protocol, and what upstream components contribute to that performance?"*

### 2.2 Proposed Coherent Set of Four Thesis Research Questions (RQ1 – RQ4)
To provide a defensible scientific framework for the thesis report (Chapters 1, 3, 4, and 5) that aligns directly with the official thesis title, four unified research questions are formulated. These questions are **explicitly classified as proposed interpretations requiring thesis-author confirmation**:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ PROPOSED COHERENT THESIS RESEARCH QUESTIONS (RQ1 – RQ4)                                         │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ RQ1 (Incident Context Grounding & Observable Normalization):                                    │
│   How effectively can technical observables and threat context be extracted from unstructured   │
│   CTI reports and normalized into verifiable incident tickets without introducing ungrounded    │
│   claims or leaking benchmark evaluation targets?                                               │
│                                                                                                 │
│ RQ2 (Knowledge Graph-Assisted Hybrid Evidence Retrieval):                                       │
│   To what extent does runtime Knowledge Graph traversal and joint candidate reranking improve   │
│   or preserve threat evidence retrieval compared to flat lexical/semantic search under fixed    │
│   evidence budgets?                                                                             │
│                                                                                                 │
│ RQ3 (Deterministic Validation of LLM Detection Proposals):                                      │
│   Can a deterministic post-generation validation gate enforce grounding, taxonomy compliance,   │
│   and operator validity on LLM-generated detection specifications where schema compliance alone│
│   fails to prevent hallucination?                                                               │
│                                                                                                 │
│ RQ4 (Detection Specificity vs. Behavioral Robustness Trade-off):                                │
│   How do multi-predicate scoped Sigma detection rules perform in discriminating malicious       │
│   procedures from benign administrative activity, and how robust are they against behavior-    │
│   preserving command-line variations?                                                           │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Master Research Question Traceability Matrix

The table below connects every research question to its claimed contribution, real source implementation, existing experimental evidence, scientific status, and identified evidence gap:

| Research Question | Claimed Contribution | Implementation Evidence (File & Symbol) | Experimental Evidence (Dataset & Artifact) | Scientific Status | Identified Evidence Gap |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **RQ1: Incident Context Grounding** *(Phân tích sự cố)* | Structured extraction of 10 observable types, canonical entity resolution, quality scoring, and strict anti-leakage grounding. | [`backend/tickets/ticket_ingestion_service.py`](file:///c:/CT502H/thesis-cti/backend/tickets/ticket_ingestion_service.py) (`TicketIngestionService`)<br>[`backend/extractors/observable_normalizer.py`](file:///c:/CT502H/thesis-cti/backend/extractors/observable_normalizer.py) (`ObservableNormalizer`)<br>[`backend/tickets/enrichment/ticket_enrichment_service.py`](file:///c:/CT502H/thesis-cti/backend/tickets/enrichment/ticket_enrichment_service.py) (`TicketEnrichmentService`) | - **9 CTI reports** (`outputs/cti_extraction_recall_metrics.json`): Micro Unique P=0.7219, R=0.8599, F1=0.7849.<br>- **50 entity merges** (`outputs/entity_resolution_adjudication_metrics.json`): Precision=0.9000.<br>- **28 controlled drafts** (`outputs/grounding_evaluation/`): 100% quality gate pass. | **PARTIALLY SUPPORTED** *(High extraction quality; lacks end-to-end incident comprehension benchmark)* | Evaluates technical observable extraction; does **not** evaluate multi-stage incident timeline diagnosis, attacker attribution reasoning, or enterprise triage accuracy. |
| **RQ2: Knowledge Graph Evidence Retrieval** *(Đồ thị tri thức)* | Runtime 2-hop ontology traversal, candidate displacement elimination via adaptive multi-factor scoring (Method D), and physical label isolation. | [`backend/graph/runtime_knowledge_graph.py`](file:///c:/CT502H/thesis-cti/backend/graph/runtime_knowledge_graph.py) (`RuntimeKnowledgeGraph`)<br>[`backend/graph/adaptive/candidate_scorer.py`](file:///c:/CT502H/thesis-cti/backend/graph/adaptive/candidate_scorer.py) (`GraphCandidateScorer`)<br>[`backend/graph/adaptive/joint_reranker.py`](file:///c:/CT502H/thesis-cti/backend/graph/adaptive/joint_reranker.py) (`JointCandidateReranker`) | - **10 holdout queries** (`outputs/kg_adaptive_eval/kg4a_metrics.json`): Method D Mean R@10 = 0.8000, 0 degraded queries (recovering Q05 from 0.1667 to 0.3333).<br>- **Delta vs Flat RRF:** $\Delta \text{Recall@10} = +0.0000$, $\Delta \text{P@10} = +0.0000$.<br>- **Hardened smoke test** (`outputs/experiments/no_kg_ablation/`): 40 edges traversed, 0 triples in prompt. | **PARTIALLY SUPPORTED** *(Proven displacement elimination; zero net recall gain over flat retrieval)* | Graph expansion eliminated candidate displacement on Q05, but provided **zero net recall improvement** over Flat-RRF. Downstream A1 rule generation ablation was not evaluated on rule execution. |
| **RQ3: Deterministic Quality Gating of LLM Proposals** *(Mô hình ngôn ngữ lớn)* | Two-stage decoupled generation: LLM synthesizes structured Detection Specification draft; deterministic validator intercepts ungrounded claims and syntax errors. | [`backend/detection_spec/detection_spec_models.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_models.py) (`LLMDetectionSpecificationDraft`)<br>[`backend/detection_spec/detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py) (`DetectionSpecValidator`)<br>[`backend/detection_spec/gemini_provider.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py) (`GeminiProvider`) | - **Controlled Mock Cohort ($N=28$):** 92.9% pass rate (26/28), intercepted 1 ATT&CK violation, 1 unsupported claim.<br>- **Live Gemini Pilot ($N=15$ attempts, 9 successes):** 100% schema validity, but **only 11.1% (1/9) verified pass rate**; intercepted 8 ungrounded log source services, 1 operator error.<br>- Stability: Field Jaccard = 1.000, Log Source Agreement = 45.0%. | **EMPIRICALLY SUPPORTED** *(Key scientific novelty)* | Live pilot sample was bounded to 9 successful generations due to remote HTTP 429 quota exhaustion. Evaluated on one commercial model (`gemini-3.6-flash`). |
| **RQ4: Detection Specificity vs. Behavioral Robustness** *(Sinh luật phát hiện)* | Deterministic Sigma compilation, 100% pySigma AST conformance, multi-predicate contextual scoping, and empirical false positive suppression on administrative tools. | [`backend/rule_generation/deterministic_sigma_compiler.py`](file:///c:/CT502H/thesis-cti/backend/rule_generation/deterministic_sigma_compiler.py) (`DeterministicSigmaCompiler`)<br>[`backend/rule_validation/external_sigma_validator.py`](file:///c:/CT502H/thesis-cti/backend/rule_validation/external_sigma_validator.py) (`ExternalSigmaValidator`)<br>[`backend/analysis/behavioral_robustness_evaluator.py`](file:///c:/CT502H/thesis-cti/backend/analysis/behavioral_robustness_evaluator.py) (`BehavioralRobustnessEvaluator`) | - **RULE-5 Controlled Benchmark ($N=15$ events across Cases 01–03):** Macro P=0.8889, R=1.0000, F1=0.9333, FPR=0.1111.<br>- **Behavioral Robustness ($N=26$ variants):** Variant Recall = 75.0% (12/16), Hard Negative FPR = 0.0% (0/10), Robustness Gap = 25.0%.<br>- Baseline comparison: unscoped literal has 10.0% FPR. | **EMPIRICALLY SUPPORTED** *(Grounded scoping verified; syntax evasion gap bounded)* | Benchmark events derived from development Cases 01–03 with unresolved historical semantic exposure. Replay on raw MDE telemetry (`deviceprocessevents.jsonl`) is unlabeled (`GROUND_TRUTH_UNAVAILABLE`). |

---

## 4. Separation Across the Nine Functional Areas

To ensure complete clarity during thesis evaluation, the pipeline's capabilities are divided into nine discrete functional areas, detailing what is implemented, what has been experimentally measured, and what remains unverified:

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 9 FUNCTIONAL AREAS OF SIGMAGEN                                                                  │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. Security Incident Analysis (Structured Ticket Ingestion & Quality Gating)                    │
│ 2. CTI Observable Extraction and Normalization                                                  │
│ 3. Hybrid Evidence Retrieval (BM25 + Dense Vector + Exact RRF)                                  │
│ 4. Knowledge Graph Expansion & Topology Management                                              │
│ 5. Multi-Source Evidence Fusion & Context Grounding                                             │
│ 6. LLM-Assisted Structured Detection Specification Generation                                   │
│ 7. Deterministic Specification Validation Gate                                                  │
│ 8. Deterministic Sigma Rule Compilation & pySigma AST Conformance                               │
│ 9. Detection Performance, Telemetry Replay & Robustness Evaluation                              │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Area 1: Security Incident Analysis
- **Implementation:** [`backend/tickets/ticket_ingestion_service.py`](file:///c:/CT502H/thesis-cti/backend/tickets/ticket_ingestion_service.py). Ingests raw incident tickets, parses JSON/text descriptions, refangs obfuscated strings (e.g. `hxxp[:]//`), and applies a fail-closed `TicketQualityGate` (requiring non-empty title, valid severity, and minimum observable count).
- **Measured Evidence:** Quality gate achieves 100% pass on valid tickets and rejects incomplete payloads with HTTP 422.
- **Scientific Status:** Technical functional verification.
- **Unverified Boundary:** Does not evaluate cognitive incident investigation, threat actor attribution logic, or blast-radius calculation.

### Area 2: CTI Observable Extraction and Normalization
- **Implementation:** [`backend/extractors/observable_normalizer.py`](file:///c:/CT502H/thesis-cti/backend/extractors/observable_normalizer.py). Extracts 10 observable categories (IPv4, IPv6, Domain, URL, MD5, SHA1, SHA256, CVE, File Path, Command-Line). Canonical entity resolution groups threat actor aliases.
- **Measured Evidence:** Evaluated on 9 CTI narrative reports (`outputs/cti_extraction_recall_metrics.json`): Micro Unique Precision = 0.7219, Recall = 0.8599, F1 = 0.7849. Entity resolution precision = 0.9000 across 50 reviewed merges (`outputs/entity_resolution_adjudication_metrics.json`).
- **Scientific Status:** Reproducible empirical result.
- **Unverified Boundary:** Evaluated on a bounded cohort of 9 reports; lacks an enterprise-scale extraction benchmark across thousands of CTI feeds.

### Area 3: Hybrid Evidence Retrieval
- **Implementation:** [`backend/services/hybrid_retrieval_service.py`](file:///c:/CT502H/thesis-cti/backend/services/hybrid_retrieval_service.py). Combines BM25 lexical retrieval, dense semantic vector embeddings, and exact indicator matching using Reciprocal Rank Fusion ($k=60$).
- **Measured Evidence:** Evaluated across 10 human-adjudicated holdout queries (`outputs/retrieval_v1_1/`): Hybrid RRF achieved MRR = 0.9333, Recall@5 = 0.7083, Recall@10 = 0.7500, nDCG@10 = 0.7723, outperforming dense-only (MRR = 0.5754).
- **Scientific Status:** Reproducible empirical result.
- **Unverified Boundary:** Tested on 10 reference development queries (35 ground-truth targets).

### Area 4: Knowledge Graph Expansion & Topology Management
- **Implementation:** [`backend/graph/runtime_knowledge_graph.py`](file:///c:/CT502H/thesis-cti/backend/graph/runtime_knowledge_graph.py). Physically isolated typed property graph comprising 15,418 nodes and 6,640 operational/reference edges. Method D implements `AdaptiveExpansionPolicy` (2-hop BFS), `GraphCandidateScorer` (linear hop penalty), and `JointCandidateReranker`.
- **Measured Evidence:** On `HOLDOUT-Q05`, Method D resolved the candidate displacement defect of unranked expansion, restoring target hits from 2 to 4 and Recall@10 from 0.1667 to 0.3333 (`outputs/kg_adaptive_eval/`).
- **Scientific Status:** Methodological defect resolution verified.
- **Unverified Boundary:** Achieved $\Delta \text{Recall@10} = +0.0000$ net gain over flat hybrid retrieval across the 10 queries. A0 vs A1 rule generation ablation was verified in an offline smoke harness but was not evaluated on rule execution.

### Area 5: Multi-Source Evidence Fusion & Context Grounding
- **Implementation:** [`backend/fusion/evidence_fusion_service.py`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py) and [`backend/detection_spec/context_assembler.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py). Merges retrieval candidates, computes 4-factor relevance scores, enforces context budget limits (`max_context_chars = 12,000`), and binds evidence citations with deterministic SHA-256 fingerprinting.
- **Measured Evidence:** Context assembler enforces fail-closed token invariants. Evidence bundles maintain 100% provenance traceability back to CTI sources.
- **Scientific Status:** Technical functional verification.
- **Unverified Boundary:** The mathematical weighting formula of the 4-factor scoring model was not individually ablated against end-to-end detection metrics.

### Area 6: LLM-Assisted Structured Detection Specification Generation
- **Implementation:** [`backend/detection_spec/gemini_provider.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py) and [`backend/application/integration/controlled_demo_llm_provider.py`](file:///c:/CT502H/thesis-cti/backend/application/integration/controlled_demo_llm_provider.py). Implements prompt engineering with untrusted delimiters, grounding instructions, and structured Pydantic output constraints (`LLMDetectionSpecificationDraft`).
- **Measured Evidence:** Live Gemini pilot ($N=15$ attempts, 9 successes on `gemini-3.6-flash`, `temperature=0.0`): 100% schema validity (9/9), but only 11.1% (1/9) pass rate on deterministic grounding (`outputs/llm_stability_gemini_final/`).
- **Scientific Status:** Reproducible empirical result (pilot snapshot).
- **Unverified Boundary:** Live API sample bounded by Free Tier quota limits (HTTP 429). Evaluated on one commercial model checkpoint.

### Area 7: Deterministic Specification Validation Gate
- **Implementation:** [`backend/detection_spec/detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py). Enforces 8 validation dimensions: ATT&CK grounding, observable citation consistency, valid log source taxonomies, field-operator semantic matrix, and anti-leakage guards.
- **Measured Evidence:** Controlled mock cohort ($N=28$): 92.9% pass rate (26/28), catching 1 ATT&CK violation and 1 unsupported claim (`outputs/grounding_evaluation/`). Live Gemini cohort ($N=9$): caught 8 ungrounded log source services and 1 invalid list operator.
- **Scientific Status:** **Strongest verified scientific finding of the thesis.**
- **Unverified Boundary:** Relies on predefined taxonomies and explicit evidence IDs; cannot evaluate open-world domain knowledge beyond configured schemas.

### Area 8: Deterministic Sigma Rule Compilation & pySigma AST Conformance
- **Implementation:** [`backend/rule_generation/deterministic_sigma_compiler.py`](file:///c:/CT502H/thesis-cti/backend/rule_generation/deterministic_sigma_compiler.py) and [`backend/rule_validation/external_sigma_validator.py`](file:///c:/CT502H/thesis-cti/backend/rule_validation/external_sigma_validator.py). Compiles verified Detection Specifications into standard Sigma YAML rules. Invokes external pySigma library for formal Abstract Syntax Tree (AST) validation.
- **Measured Evidence:** 100% pySigma AST validity across all compiled rules in Cases 01–03 and live runs (`outputs/rule_validation/`).
- **Scientific Status:** Technical verification.
- **Unverified Boundary:** pySigma conformance proves syntactic and SIEM-transpilation validity; it does **not** prove runtime detection efficacy against real enterprise telemetry.

### Area 9: Detection Performance, Telemetry Replay & Robustness Evaluation
- **Implementation:** [`backend/rule_evaluation/`](file:///c:/CT502H/thesis-cti/backend/rule_evaluation/) and [`backend/analysis/behavioral_robustness_evaluator.py`](file:///c:/CT502H/thesis-cti/backend/analysis/behavioral_robustness_evaluator.py). Evaluates compiled rules against controlled ground-truth event pairs and 26 telemetry variants.
- **Measured Evidence:** RULE-5 controlled benchmark ($N=15$ events): Macro Precision = 0.8889, Macro Recall = 1.0000, Macro F1 = 0.9333, FPR = 0.1111 (`outputs/rule_evaluation/summary.json`). Behavioral robustness ($N=26$ variants): Recall = 75.0%, FPR = 0.0%, Robustness Gap = 25.0% (`outputs/behavioral_robustness/robustness_summary.json`).
- **Scientific Status:** Reproducible empirical result on procedure fixtures.
- **Unverified Boundary:** Raw MDE telemetry (`deviceprocessevents.jsonl`) is unlabeled (`GROUND_TRUTH_UNAVAILABLE`). Base rules derived from development Cases 01–03 with historical semantic exposure.

---

## 5. Audit Conclusion & Recommendations for Thesis Authors

1. **Adopt Proposed RQ1–RQ4:** The four proposed research questions provide a coherent narrative linking CTI extraction, Knowledge Graphs, LLM generation, and detection robustness.
2. **Standardize Phrasing in Chapter 1:** Explicitly define "Phân tích sự cố" as technical observable extraction, normalization, and contextual evidence grounding rather than autonomous incident triage.
3. **Present KG as Provenance & Displacement Protection:** Frame the Knowledge Graph contribution around candidate displacement elimination (recovering Q05) and ontological provenance, rather than claiming empirical recall boosts.
4. **Emphasize the Two-Stage Grounding Gate:** Highlight Finding 1 (100% schema compliance coexisting with 88.9% grounding errors) as the thesis's primary methodological contribution to AI security engineering.
