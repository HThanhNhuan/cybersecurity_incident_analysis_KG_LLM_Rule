# SIGMAGEN SCIENTIFIC AUDIT — DOCUMENT 03
# DATASETS, EXPERIMENTAL EVIDENCE & METRICS INVENTORY

**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Audit Milestone:** APP-5 Batch 1 — Read-Only Scientific & Thesis Readiness Audit  
**Status:** **AUTHORITATIVE SCIENTIFIC AUDIT (READ-ONLY)**

---

## 1. Sigma Rule Quality & Verification Audit

### 1.1 Multi-Gate Quality Verification Matrix

In SigmaGen, detection rule generation and evaluation pass through six formal verification gates. The matrix below defines what each gate actually inspects, what a `PASS` status signifies, and what it does **not** prove:

| Verification Gate | What Is Actually Checked | Recorded Evidence Artifact | What `PASS` Meaningfully Proves | What `PASS` Does NOT Prove |
| :--- | :--- | :--- | :--- | :--- |
| **Gate 1: Schema Correctness** | Syntactic and type validity of `LLMDetectionSpecificationDraft` against Pydantic model definition. | In-memory Pydantic validation object; step metadata. | The LLM generated well-formed JSON containing required fields (`title`, `log_source`, `selection_conditions`, etc.). | Does **not** prove the fields or values are true, grounded in CTI evidence, or valid in real SIEM telemetry. |
| **Gate 2: Grounding Consistency** | Citation consistency: `evidence_ids` in conditions match top-level set-union; ATT&CK technique IDs exist in CTI evidence context. | `ValidationRunRecord` in `data/app.db`; validation messages list. | The draft did not cite non-existent evidence IDs or ungrounded ATT&CK techniques. | Does **not** prove the detection logic is effective against real malware or that observables are unique. |
| **Gate 3: Operator & Field Matrix** | Semantic pairing of operators (`equals`, `contains`, `in`, `regex`) with scalar vs. list data types; field names exist in taxonomy. | `DetectionSpecValidator` audit trail; `ValidationStatus.VERIFIED`. | No invalid syntax like `contains` paired with an array; no ungrounded log source services (e.g. `sysmon` when only `process_creation` was given). | Does **not** prove the field exists in an enterprise SIEM or that the regex is performant under high EPS load. |
| **Gate 4: Sigma YAML Compilation** | Deterministic transpilation of AST into standardized Sigma YAML; canonical dictionary key ordering; clean indentation. | `compilation_manifest.json`; `sigma_rule.yml` text string. | The specification was compiled deterministically without syntax errors into valid YAML. | Does **not** prove the rule will compile to SIEM queries or that it has non-zero detection coverage. |
| **Gate 5: pySigma Conformance** | pySigma official AST parser execution; rule schema conformance; standard field mapping verification. | `ValidationRunRecord` with `pysigma_ast_status: PASS`. | The rule complies with official SigmaHQ specification v2 and can be ingested by pySigma SIEM transpilers. | Does **not** prove the rule will catch real-world attack procedures or that it will not cause alert storms. |
| **Gate 6: SIEM SPL Transpilation** | Translation of Sigma YAML into executable Splunk Search Processing Language (SPL) using `pySigma-backend-splunk`. | `TranslationRunRecord` in `data/app.db`; generated SPL query. | The rule can be translated into a valid Splunk query against standard index schemas. | Does **not** prove the target index exists in a customer environment or that field mappings match local sourcetypes. |
| **Gate 7: Telemetry Execution** | Execution of rule conditions against event streams using `TelemetryReplayService` or `RuleEvaluationService`. | `ReplayRunRecord` (match count); `EvaluationRunRecord` ($TP, FP, TN, FN$). | The rule executed without exceptions and captured matching records. | On unlabeled telemetry, does **not** prove detection accuracy. On controlled fixtures, applies only to evaluated test events. |

---

### 1.2 Audited Status of System Performance Metrics

The audit investigated which detection engineering and machine learning metrics are actually computed and recorded by the system:

| Metric Name | Formally Computed in SigmaGen? | Value or Recording Status | Methodological Interpretation & Source |
| :--- | :---: | :---: | :--- |
| **Precision** | **YES** *(on controlled benchmark)* | **0.8889** (Macro), **0.8750** (Micro) | Measured on 15 controlled events across Cases 01–03 (`outputs/rule_evaluation/summary.json`). |
| **Recall (TPR)** | **YES** *(on controlled benchmark)* | **1.0000** (Macro), **1.0000** (Micro) | Perfect detection on evaluated positive procedure fixtures. |
| **F1-Score** | **YES** *(on controlled benchmark)* | **0.9333** (Macro), **0.9333** (Micro) | Harmonic mean of precision and recall on the controlled benchmark. |
| **False Positive Rate (FPR)** | **YES** *(on controlled benchmark)* | **0.1111** (Macro), **0.1250** (Micro) | Driven by administrative software update tasks in Case 02 (Office ClickToRun). |
| **False Negative Rate (FNR)** | **YES** *(on controlled benchmark)* | **0.0000** (Macro), **0.0000** (Micro) | Zero false negatives on the 7 evaluated positive procedure fixtures. |
| **Variant Recall (Robustness)** | **YES** *(on behavioral variants)* | **75.0%** (12 / 16) | Evaluated on 26 telemetry variants for Case 01 (`outputs/behavioral_robustness/robustness_summary.json`). |
| **Hard Negative FPR (Robustness)** | **YES** *(on behavioral controls)* | **0.0%** (0 / 10) | Zero false positives on legitimate administrative scripts and colliding tools (`certutil -encode`). |
| **Observed Robustness Gap** | **YES** *(syntax evasion deficit)* | **25.0%** | Deficit between baseline recall (100%) and variant recall (75%) caused by literal CLI flag dependencies. |
| **Observable Extraction Recall** | **YES** *(on CTI reports)* | **85.99%** (Unique R), **90.50%** (Micro R) | Measured across 9 CTI reports against human annotations (`outputs/cti_extraction_recall_metrics.json`). |
| **Observable Extraction Precision**| **YES** *(on CTI reports)* | **72.19%** (Unique P), **69.53%** (Micro P) | Measured across 9 CTI reports (`outputs/cti_extraction_recall_metrics.json`). |
| **Entity Resolution Precision** | **YES** *(on canonical merges)* | **90.0%** (27 / 30) | Measured on 30 reviewed auto-merges (`outputs/entity_resolution_adjudication_metrics.json`). |
| **Retrieval MRR / nDCG@10** | **YES** *(on holdout queries)* | **MRR: 0.9333, nDCG@10: 0.7723** | Measured on 10 holdout queries for Hybrid RRF (`outputs/02_retrieval/RETRIEVAL_EVALUATION.md`). |
| **Generation Success Rate** | **YES** *(in live pilot)* | **60.0%** (9 / 15) | Live Gemini Free Tier pilot (`outputs/llm_stability_gemini_final/llm_stability_summary.json`). |
| **Validator Pass Rate (Live LLM)** | **YES** *(in live pilot)* | **11.1%** (1 / 9) | 8 of 9 successful live Gemini drafts failed grounding checks (`outputs/llm_stability_gemini_final/`). |
| **Validator Pass Rate (Controlled)**| **YES** *(on mock cohort)* | **92.9%** (26 / 28) | Evaluated on 28 controlled test drafts (`outputs/grounding_evaluation/`). |
| **Enterprise Telemetry TP / FP** | **NO** *(UNAVAILABLE)* | `null` (`None`) | Raw MDE telemetry (`deviceprocessevents.jsonl`) is 100% unlabeled. Formally declared `GROUND_TRUTH_UNAVAILABLE`. |

---

## 2. Research Datasets, Leakage & Evaluation Validity

### 2.1 Complete Research Dataset Inventory

The repository incorporates six primary dataset assets:

| Dataset Name | Source & Provenance | Version / Checkpoint | Physical Size / Record Count | Ground-Truth Label Availability | Pipeline Usage & Partition Role | Relationship to Frozen Cases | Historical Exposure Status | Permitted Academic Conclusions |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **MITRE Enterprise ATT&CK** | MITRE Corporation (STIX 2.1) | v19.2 (Oct 2026) | 26,086 STIX objects; 858 techniques; 21,262 relationships | Authoritative taxonomic labels (Tactics, Techniques, Sub-techniques) | `KNOWLEDGE SPLIT`: Reference taxonomy for KG construction and validator grounding checks. | Supplies technique metadata for Cases 01 (`T1059.001`), 02 (`T1053.005`), and 03 (`T1071.001`). | Pure reference knowledge; zero leakage. | Standard taxonomic reference for enterprise threat behaviors. |
| **CTI-REALM Evaluation Suite** | UK NCSC / Inspect Evals | `src/inspect_evals/cti_realm/` | 50 Stratified tasks (`aks_001` - `aks_050`); 37 reports; 392 evidence items | Gold answer detection queries (`dataset_answers_stratified_50.jsonl`) | `EVALUATION SPLIT` (Answers quarantined in `EXCLUDED_REFERENCE_ANSWER`). | Cases 01–03 do **not** originate from CTI-REALM (CTI-REALM is 100% Linux/AKS focused). | Answers quarantined; direct identifier contamination NOT DETECTED. | Evaluates observable extraction; answers never leaked into prompts. |
| **DigitalSide Threat-Intel** | DigitalSide OSINT Feeds | Commit `dddead2` (Sep 2026) | 1,062 CSV feeds (81,690 rows); 1,063 MISP events | Weak IOC labels (malware family, tag list) | `KNOWLEDGE SPLIT`: Empirical threat feed for KG IOC expansion and network telemetry grounding. | Case 03 (`TICKET-DS-003`) derived from DigitalSide C2 IP (`198.51.100.25`). | Ingested as external threat intelligence. | Real-world OSINT feed for network indicator extraction. |
| **Controlled Ground-Truth Benchmark** | Independently authored by thesis researchers | `outputs/rule_evaluation/benchmark/` | 15 normalized telemetry events (7 ATTACK, 8 BENIGN) | Complete, row-level ground-truth labels ($y \in \{\text{ATTACK}, \text{BENIGN}\}$) | `EVALUATION SPLIT`: Primary benchmark for RULE-5 detection metrics ($P, R, F1, \text{FPR}$). | Derived directly to evaluate Cases 01, 02, and 03 (5–6 events per case). | Benchmark events isolated; prompt tuning on cases occurred historically (`UNRESOLVED`). | Evaluates rule discrimination between target attack procedures and benign admin controls. |
| **Behavioral Telemetry Benchmark** | Independently authored by thesis researchers | `outputs/behavioral_robustness/` | 26 isolated telemetry instances (16 positives, 10 hard negatives) | Complete row-level labels with variant category tags | `EVALUATION SPLIT`: Evaluates command-line and path evasion robustness for Case 01 (`LR-WIN-PS-001`). | Targets Case 01 (`case_01_powershell_encoded`). | Base rule is development-exposed; 26 variants are independently generated test fixtures. | Measures robustness gap (25.0%) against behavior-preserving syntactic mutations. |
| **Empirical MDE Telemetry** | Microsoft Defender for Endpoint export | `deviceprocessevents.jsonl` | 5,000 cached records across 73 columns | **0 labels (100% UNLABELED)** | Operational replay only (`RULE-4`). Quarantined from metric computation. | Replayed against Case 02, producing 17 unconfirmed matches. | Completely unlabeled enterprise background. | Replay demonstrates operational throughput; cannot compute Precision, Recall, or FPR. |

---

### 2.2 Leakage Controls & Historical Semantic Exposure

1. **Direct Identifier Contamination Is Formally Disproven:**  
   The `LeakageAuditor` verified that zero benchmark event IDs (e.g. `BENCH-EV-001`) and zero CTI-REALM answer keys appear in generation artifacts, prompt contexts, or persisted detection specifications.
2. **Historical Semantic Exposure Remains Conservatively `UNRESOLVED`:**  
   Cases 01–03 were created early during pipeline development (Phases RULE-1 through RULE-5) to guide compiler rules, template structures, and validator logic. Because developers had prior knowledge of target attack patterns when refining prompt templates, and because full prompt transcripts from those early runs were not persisted to disk, **Cases 01–03 represent an in-sample verification benchmark with unresolved historical semantic exposure**.
3. **What This Means for the Thesis Report:**  
   - The thesis **must not** claim that 100% recall on Cases 01–03 proves zero-shot generalization across arbitrary, unobserved MITRE ATT&CK techniques.
   - The thesis **must** present Cases 01–03 as an *in-sample functional verification benchmark*, and cite the *26-variant Behavioral Robustness Evaluation* as the primary independent test of detection resilience under telemetry variation.

---

## 3. Master Existing Experimental Results Inventory

The table below catalogs all existing empirical experiments in the repository, their operational configurations, audited sample sizes, actual results, and scientific validity classifications:

| Experiment ID & Name | Purpose & Research Question | Evaluated Dataset | Operating Mode | Sample Size ($N$) | Evaluated Metrics | Actual Empirical Result | Source Artifact Path | Scientific Classification | Methodological Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **EXP-01: CTI Extraction Recall** | Evaluate technical observable extraction accuracy from unstructured CTI text. | 9 annotated CTI narrative reports (`outputs/cti_annotation_subset.json`) | Offline batch evaluation | 9 reports (358 ground-truth observables) | Micro/Macro Precision, Recall, F1 | Micro Unique:<br>Precision = **0.7219**<br>Recall = **0.8599**<br>F1 = **0.7849** | `outputs/cti_extraction_recall_metrics.json` | `REPRODUCIBLE_EMPIRICAL_RESULT` | Evaluated on 9 reports; high-level incident triage and attribution intent are not evaluated. |
| **EXP-02: Entity Resolution Precision** | Evaluate accuracy of canonical entity resolution auto-merging across threat actors. | 50 human-reviewed entity pairs (`outputs/entity_resolution_review_sample.json`) | Offline adjudication | 50 candidate pairs (30 auto-merges, 10 relations, 10 unresolved) | Merge Precision, Provenance Preservation Rate | Auto-Merge Precision = **0.9000** (27/30)<br>Provenance Preservation = **1.0000** (23/23) | `outputs/entity_resolution_adjudication_metrics.json` | `REPRODUCIBLE_EMPIRICAL_RESULT` | Overall corpus recall is unavailable without full manual entity linkage across all sources. |
| **EXP-03: Retrieval Fusion Comparison** | Benchmark 6 retrieval algorithms on security engineering holdout queries. | 10 reference development queries (35 ground-truth targets) | Offline batch retrieval | 10 queries | Precision@5, Recall@5, Recall@10, MRR, nDCG@10 | Hybrid RRF (Method E):<br>MRR = **0.9333**<br>Recall@10 = **0.7500**<br>nDCG@10 = **0.7723** | `docs/02_retrieval/RETRIEVAL_EVALUATION.md`<br>`outputs/retrieval_v1_1/` | `REPRODUCIBLE_EMPIRICAL_RESULT` | Bounded development query set ($N=10$); dense embeddings perform poorly alone (MRR=0.5754). |
| **EXP-04: KG Adaptive Reranking (Method D)** | Test whether adaptive joint reranking resolves candidate displacement. | 10 reference queries on `RuntimeKnowledgeGraph` | Offline graph traversal | 10 queries | Mean Recall@10, Mean Precision@10, Degraded Queries Count | Method D:<br>Recall@10 = **0.8000**<br>Degraded Queries = **0**<br>Net $\Delta$ vs Flat = **+0.0000** | `outputs/kg_adaptive_eval/kg4a_metrics.json`<br>`outputs/kg_adaptive_eval/kg4a_displacement_analysis.json` | `REPRODUCIBLE_EMPIRICAL_RESULT` | Eliminates candidate displacement on Q05, but provides zero net recall gain over flat hybrid retrieval. |
| **EXP-05: Grounding Quality Verification** | Verify deterministic validator coverage against contract violation rules. | 28 structured drafts across 19 tickets | `CONTROLLED_TEST_PROVIDER` (`controlled-deterministic-v1`) | 28 drafts | Verification Pass Rate, Failure Rate, Error Taxonomy | Verification Pass Rate = **92.9%** (26/28)<br>Failures = **7.1%** (2/28: 1 ATT&CK, 1 claim) | `outputs/grounding_evaluation/grounding_quality_report_controlled_test_provider.json` | `TECHNICAL_FUNCTIONAL_VERIFICATION` | Evaluated on controlled mock drafts; does **not** measure live LLM hallucination rate. |
| **EXP-06: Live Gemini Stability Pilot** | Measure structured generation stability and grounding adherence under live LLM calls. | 3 security tickets (`TICKET-LLM-001`, `E2E-002`, `E2E-003`) | `EXTERNAL_LIVE_PROVIDER` (`gemini-3.6-flash`, $T=0.0$) | 15 attempted calls (9 successful, 6 failed) | Provider Success Rate, Schema Validity, Verified Rate, Jaccard Stability | Provider Success = **60.0%** (9/15)<br>Schema Validity = **100.0%** (9/9)<br>Verified Rate = **11.1%** (1/9)<br>Field Jaccard = **1.000**<br>Values Jaccard = **0.533** | `outputs/llm_stability_gemini_final/llm_stability_summary.json` | `REPRODUCIBLE_EMPIRICAL_RESULT` *(Pilot Snapshot)* | Incomplete sample on Ticket 003 due to remote HTTP 429 quota exhaustion; evaluated on single model checkpoint. |
| **EXP-07: RULE-5 Detection Benchmark** | Measure detection accuracy and false alarm resistance on controlled event pairs. | 15 controlled event pairs (7 Attack, 8 Benign) across Cases 01–03 | Offline deterministic replay | 15 events (Case 01: 6, Case 02: 5, Case 03: 4) | Precision, Recall, F1, FPR, Specificity, Accuracy | Macro Average:<br>Precision = **0.8889**<br>Recall = **1.0000**<br>F1 = **0.9333**<br>FPR = **0.1111** | `outputs/rule_evaluation/summary.json`<br>`outputs/rule_evaluation/evidence_cards/` | `DEVELOPMENT_CASE_RESULT` | Base cases have historical semantic development exposure; Case 02 triggers on benign Office CTR tasks (FPR=0.33). |
| **EXP-08: Behavioral Telemetry Robustness** | Measure detection resilience against behavior-preserving syntactic command-line mutations. | 26 isolated telemetry instances for `case_01_powershell_encoded` | Offline AST predicate replay | 26 instances (16 Positives, 10 Hard Negatives) | Variant Recall, Hard Negative FPR, Robustness Gap | Variant Recall = **75.0%** (12/16)<br>Hard Negative FPR = **0.0%** (0/10)<br>Robustness Gap = **25.0%** | `outputs/behavioral_robustness/robustness_summary.json`<br>`outputs/behavioral_robustness/robustness_results.csv` | `REPRODUCIBLE_EMPIRICAL_RESULT` | Evaluated on reconstructed AST predicates, not raw compiled Sigma YAML execution. Misses `-e`, `-ec`, `/enc`, `pwsh.exe`. |
| **EXP-09: Offline No-KG Smoke Ablation** | Verify harness execution, timeout controls, and candidate ranking invariance between A0 and A1. | Controlled smoke ticket `TICKET-SMOKE-PS-001` | Offline deterministic mock harness | 2 trials (1 A0 KG, 1 A1 No-KG) | Gating status, edge counts, prompt triples, ranking invariance | A0: 40 traversed edges, 0 prompt triples.<br>A1: 0 edges, 0 prompt triples.<br>Candidate ranking: 100% invariant. | `outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/` | `CONTROLLED_DEMONSTRATION` | Verifies harness plumbing and ranking invariance; does **not** evaluate detection metrics against telemetry. |

---

## 4. Synthesis of Permitted vs. Disclaimed Thesis Statements

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ PERMITTED SCIENTIFIC CLAIMS (SUPPORTED BY EVIDENCE)                                             │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. SigmaGen implements a working 12-stage pipeline that compiles structured CTI incident       │
│    tickets into 100% pySigma-conformant Sigma detection rules.                                  │
│ 2. CTI observable extraction achieves 0.86 recall and 0.72 precision across 9 reports.         │
│ 3. Canonical entity resolution achieves 0.90 precision across 30 reviewed auto-merges.         │
│ 4. Hybrid BM25/Dense RRF retrieval achieves MRR 0.9333 on security holdout queries.             │
│ 5. Knowledge Graph Method D eliminates candidate displacement, recovering Q05 recall.          │
│ 6. In live LLM generation, 100% schema validity coexists with an 88.9% grounding failure rate. │
│ 7. Deterministic validation successfully intercepts ungrounded log sources and operator errors. │
│ 8. Scoped multi-predicate rules eliminate false alarms on tested benign utilities (FPR = 0.0%).│
│ 9. Compiled command-line predicates exhibit an observed 25.0% robustness gap against CLI syntax│
│    abbreviations (-e, -ec, /enc) and alternate interpreters (pwsh.exe).                         │
│ 10. Direct benchmark identifier leakage was formally audited and verified as NOT DETECTED.     │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ STRICTLY DISCLAIMED CLAIMS (UNSUPPORTED / PROHIBITED)                                           │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. DO NOT claim the Knowledge Graph improves net retrieval accuracy or recall (Delta is +0.0000).│
│ 2. DO NOT claim the Knowledge Graph improves end-to-end rule detection accuracy (unevaluated).  │
│ 3. DO NOT claim the system performs autonomous cyber incident triage, diagnosis, or attribution.│
│ 4. DO NOT claim zero enterprise false positives or production SOC deployment readiness.        │
│ 5. DO NOT claim that 100% recall on Cases 01–03 represents out-of-sample generalization.       │
│ 6. DO NOT claim that LLM hallucination has been eliminated (it is intercepted, not prevented). │
│ 7. DO NOT report precision, recall, or FPR on raw enterprise telemetry (it is 100% unlabeled).  │
│ 8. DO NOT equate controlled test provider pass rates (92.9%) with live LLM accuracy (11.1%).   │
│ 9. DO NOT present missing ablation metrics as 0.0; they are formally ABLATION_ARTIFACT_UNAVAILABLE.│
│ 10. DO NOT claim multi-model generalizability based on a single model checkpoint (gemini-3.6-flash).│
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```
