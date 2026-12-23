# SIGMAGEN SCIENTIFIC AUDIT — DOCUMENT 04
# RESEARCH GAPS & MINIMAL EXPERIMENTAL PLAN

**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Target Defense Preparation Deadline:** December 12, 2026  
**Audit Milestone:** APP-5 Batch 1 — Read-Only Scientific & Thesis Readiness Audit  
**Status:** **AUTHORITATIVE SCIENTIFIC AUDIT (READ-ONLY)**

---

## 1. Research Gap Analysis & Prioritization Framework

To maximize thesis defensibility before the December 12, 2026 deadline, identified research gaps are evaluated against eight objective criteria:
1. **Scientific Importance:** Does the gap address a core theoretical question?
2. **Impact on Official Thesis Title:** Does resolving the gap directly support the title claims (*Phân tích sự cố*, *LLM*, *Đồ thị tri thức*, *Sinh luật phát hiện*)?
3. **Availability of Existing Data:** Can the experiment run on existing repository datasets without external data collection?
4. **Implementation Effort:** Can the harness be executed with minimal code modifications?
5. **Computational Cost:** Can it run on local commodity workstations without cloud GPUs or expensive API credits?
6. **Reproducibility:** Can the protocol be replicated deterministically offline?
7. **Leakage Risk:** Does the experiment maintain strict isolation from benchmark answers?
8. **Feasibility Before December 12, 2026:** Can it be completed, analyzed, and integrated into the thesis within the remaining timeframe?

### Prioritization Taxonomy:
- **`P0` (Essential for Defensible Thesis Conclusions):** A critical empirical gap that directly affects a central thesis claim. Must be addressed experimentally OR explicitly bounded in the thesis limitations.
- **`P1` (Important Contribution Gap):** Enhances scientific rigor and depth; can be presented as a documented limitation if time does not permit execution.
- **`P2` (Optional Extension / Future Work):** Long-term research extensions appropriately deferred to Chapter 5.

---

## 2. Prioritized Research Gap Ranking

| Priority Rank | Gap Identifier & Research Question | Affected Thesis Title Dimension | Feasibility Before Dec 12, 2026 | Existing Infrastructure Readiness | Recommended Action |
| :---: | :--- | :--- | :---: | :--- | :--- |
| **P0-1** | **Causal End-to-End A0 (KG) vs. A1 (No-KG) Detection Rule Quality Ablation**<br>*Does Knowledge Graph expansion causally improve or alter the detection efficacy of compiled Sigma rules?* | Dimension B (*Đồ thị tri thức*) & Dimension C (*Sinh luật phát hiện*) | **HIGH** | Harness already implemented and verified in `outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/`. | **Execute Minimal Experiment EXP-A** |
| **P0-2** | **Out-of-Sample Detection Generalization Benchmark (Case 04)**<br>*Does the pipeline generate valid, accurate Sigma rules for an unseen threat technique not used during prompt development?* | Dimension A (*Phân tích sự cố*) & Dimension C (*Sinh luật phát hiện*) | **HIGH** | Benchmark schema and compiler already support arbitrary MITRE ATT&CK techniques. | **Execute Minimal Experiment EXP-B** |
| **P1-1** | **Command-Line Syntax Robustness Expansion in Compiler**<br>*Can automated flag-alias expansion (-e, -ec, /enc) eliminate the observed 25.0% robustness gap?* | Dimension C (*Sinh luật phát hiện*) | **MEDIUM** | AST compiler and behavioral replay harness already operational. | Can be executed as EXP-C or documented as an algorithmic limitation. |
| **P1-2** | **Offline Multi-Run Sampling Invariance Audit ($N=30$)**<br>*What is the exact distribution of discrete selection differences across repeated generation runs?* | Dimension B (*Mô hình ngôn ngữ lớn*) | **HIGH** | `CONTROLLED_TEST_PROVIDER` can run 30 repetitions instantly offline. | Document existing 15-call live pilot with offline invariance analysis. |
| **P2-1** | **Multi-Model LLM Benchmark (GPT-4o, Claude 3.5 Sonnet, Llama 3)**<br>*How do open-weight models compare to commercial frontier models under the grounding gate?* | Dimension B (*Mô hình ngôn ngữ lớn*) | **LOW** (Requires API keys / GPU) | Adapter interface exists; API access and budget constrained. | Defer to Chapter 5 (Future Work). |
| **P2-2** | **Enterprise SIEM Incident Triage & Comprehension Benchmark**<br>*How accurately does the system diagnose multi-stage attack campaigns compared to human SOC analysts?* | Dimension A (*Phân tích sự cố an ninh mạng*) | **LOW** (Requires SOC data) | ST-1/ST-2 focus on observable extraction, not cognitive triage. | Formally bound Dimension A scope in Chapter 1. |

---

## 3. Minimal Essential Experiment Specifications

Only the two **P0** experiments are recommended for execution before the defense. Complete scientific specifications are provided below:

---

### Minimal Experiment EXP-A: Causal A0 (KG-Assisted) vs. A1 (No-KG) Detection Rule Ablation

#### 1. Research Question
Does the incorporation of Knowledge Graph 2-hop traversal and adaptive candidate reranking produce an empirically measurable difference in the detection accuracy, false positive rate, or semantic scoping of compiled Sigma rules compared to flat hybrid retrieval alone?

#### 2. Hypothesis
- **Null Hypothesis ($H_0$):** Under fixed context budget constraints, the detection specifications and compiled Sigma rules produced by Arm A0 (`KG_ASSISTED`) and Arm A1 (`NO_KG`) exhibit identical detection performance ($P_{A0} = P_{A1}$, $R_{A0} = R_{A1}$, $\text{FPR}_{A0} = \text{FPR}_{A1}$) because flat hybrid retrieval already captures necessary primary indicators.
- **Alternative Hypothesis ($H_1$):** Arm A0 incorporates ontological graph relationships (e.g. child process executions, parent LOLBAS tools) that alter selection predicates, achieving higher detection specificity or lower false positive rates on administrative controls.

#### 3. Baseline & Treatment
- **Baseline (Arm A1 — Treatment Control):** Graph traversal disabled (`graph_expansion_status = DISABLED`). Hybrid retrieval candidates are scored solely by flat BM25 + dense RRF; Evidence Fusion operates without graph candidate pooling ($S_{\text{graph}} = 0$).
- **Treatment (Arm A0 — Full Pipeline):** Graph traversal active (`graph_expansion_status = ACTIVE`). Bounded 2-hop BFS traverses `RuntimeKnowledgeGraph`; candidates scored via `GraphCandidateScorer` and merged via `JointCandidateReranker`.

#### 4. Controlled Execution Invariants (Parity Proof)
- **Identical Input Tickets:** Evaluated across a standardized cohort of 5 tickets (e.g., Cases 01–03 plus 2 additional synthetic incident tickets).
- **Identical Retrieval Corpus:** Unified evidence store (11,539 items) indexed identically.
- **Identical Provider & Sampling:** Deterministic offline provider (`controlled-deterministic-v1`) or fixed live model (`gemini-3.6-flash`, $T=0.0$) with identical seeds.
- **Identical Validation & Compilation:** Evaluated by the same `DetectionSpecValidator` (SHA-256 verified) and `DeterministicSigmaCompiler` (SHA-256 verified).
- **Identical Evaluation Harness:** Both rule sets executed against the same ground-truth telemetry events.

#### 5. Evaluated Metrics
1. **Context Differentiation:** Jaccard similarity of selected evidence IDs between Arm A0 and Arm A1 bundles.
2. **Rule Predicate Equivalence:** Boolean indicator of whether Arm A0 and Arm A1 compiled identical Sigma YAML strings.
3. **Detection Accuracy Deltas:**
   $$\Delta \text{Precision} = \text{Precision}_{A0} - \text{Precision}_{A1}$$
   $$\Delta \text{Recall} = \text{Recall}_{A0} - \text{Recall}_{A1}$$
   $$\Delta \text{FPR} = \text{FPR}_{A0} - \text{FPR}_{A1}$$

#### 6. Expected Output Artifacts
- Manifest: `outputs/experiments/no_kg_ablation/final_study/study_manifest.json`
- Per-trial logs: `outputs/experiments/no_kg_ablation/final_study/trial_*.json`
- Statistical summary: `outputs/experiments/no_kg_ablation/final_study/ablation_summary.json`
- Comparative report: `outputs/experiments/no_kg_ablation/final_study/A0_A1_COMPARATIVE_REPORT.md`

#### 7. Leakage Controls
- Evaluated strictly using runtime-safe tickets with `attack_ids=[]` and `canonical_ids=[]`.
- Telemetry evaluation events quarantined from prompt contexts.

#### 8. Acceptance Criteria (Methodological Completeness)
- Execution completes 100% of planned trials without pipeline crashes or timeouts.
- All code hashes (validator, compiler) recorded and verified identical across arms.
- Metric deltas reported truthfully: if $\Delta = 0.0000$, $H_0$ is accepted without attempting post-hoc parameter tuning.

---

### Minimal Experiment EXP-B: Out-of-Sample Detection Generalization Benchmark (Case 04)

#### 1. Research Question
Can the SigmaGen pipeline ingest a completely novel security incident ticket representing a MITRE ATT&CK technique not utilized during prompt template development, and generate a pySigma-conformant detection rule that accurately detects malicious executions while rejecting benign controls?

#### 2. Hypothesis
The two-stage grounded generation architecture generalizes to unobserved threat techniques: given a valid incident ticket for an unseen technique (e.g., `T1059.003` Windows Command Shell or `T1003.001` LSASS Memory Dumping), the pipeline will generate an authorized Detection Specification and compiled Sigma rule that achieves $\ge 80\%$ recall on targeted attack events with bounded false alarms.

#### 3. Baseline & Treatment
- **Benchmark Target:** A completely new evaluation case: **Case 04: Process Injection or Credential Dumping** (e.g. `case_04_lsass_dumping`, `T1003.001`).
- **Baseline Comparison:**
  - Baseline A: Standalone IOC match (`procdump.exe` or `lsass.exe` unscoped).
  - Baseline B: Raw ungrounded ticket observables.
  - SigmaHQ Reference: Community rule `proc_access_win_lsass_dump.yml`.

#### 4. Input Data & Ground-Truth Construction
- **Input Ticket (`TICKET-EVAL-004`):** Derived from a published CTI report detailing LSASS dumping via `procdump.exe` or `comsvcs.dll`.
- **Ground-Truth Test Fixture (8 Events):**
  - 4 Positive Attack Controls: Atomic Red Team procedures for `T1003.001` (`procdump.exe -ma lsass.exe`, `rundll32.exe comsvcs.dll, MiniDump`).
  - 4 Negative Benign Controls: Legitimate system processes accessing LSASS (e.g. `csrss.exe`, antivirus scanner, Windows Error Reporting `werfault.exe`).

#### 5. Evaluated Metrics
1. **Pipeline Traversal:** Strict execution of all 12 canonical stages.
2. **Grounding Adherence:** `DetectionSpecValidator` status (`VERIFIED` vs `NEEDS_REVISION`).
3. **pySigma Conformance:** AST validity (`PASS`).
4. **Controlled Detection Metrics:** $TP, FP, TN, FN$, Precision, Recall, F1, FPR.

#### 6. Expected Output Artifacts
- Seed dossier: `outputs/rule_evaluation/evidence_cards/case_04_lsass_dumping.json`
- Labeled events: Appended to `outputs/rule_evaluation/benchmark/labeled_events.jsonl`
- Updated summary: `outputs/rule_evaluation/summary_v2.json`

#### 7. Leakage Controls
- Zero historical exposure: Case 04 was not used during any earlier development phase.
- Prompts, compiler rules, and templates must remain **completely frozen** (zero prompt adjustments to accommodate Case 04).

#### 8. Acceptance Criteria (Methodological Completeness)
- Zero template or prompt modifications permitted before or during execution.
- If the rule fails validation or misses attack variants, the failure is documented as an authentic measure of generalization boundaries.

---

## 4. Execution Feasibility & Defense Timeline

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ RECOMMENDED SCHEDULE TO DECEMBER 12, 2026                                                       │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Nov 15 – Nov 20: Thesis Chapters 1 & 2 Drafting (Introduction, Background, Related Work).      │
│ Nov 21 – Nov 26: (Optional) Execute EXP-A (A0 vs A1 Ablation) & EXP-B (Case 04 Benchmark).     │
│ Nov 27 – Dec 03: Thesis Chapters 3 & 4 Drafting (Methodology, Implementation, Results).         │
│ Dec 04 – Dec 08: Thesis Chapter 5 Drafting (Discussion, Limitations, Future Work).             │
│ Dec 09 – Dec 12: Final Review, Oral Defense Slides Preparation, and Submission.                 │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

> **Crucial Strategic Note for the Thesis Candidate:**  
> If time constraints prevent executing EXP-A and EXP-B, **the thesis remains defensible without them**, provided that the existing findings (Method D displacement elimination, 100% schema vs 11.1% grounding pass, RULE-5 in-sample metrics, and the 25% behavioral robustness gap) are presented transparently with their documented limitations.
