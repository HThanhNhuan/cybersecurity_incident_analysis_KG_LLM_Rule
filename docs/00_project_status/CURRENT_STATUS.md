# Current Project Status

**Official Thesis Title:** Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện  
**System:** SigmaGen — Grounded CTI Detection Engineering Research Demonstrator  
**Repository:** `thesis-cti` (`C:\CT502H\thesis-cti`)  
**Active Research Branch:** `research/llm-1.2-live-pilot`  
**Latest Research Freeze:** APP-4.4D Scoped Research Freeze ([`APP44D_FREEZE_MANIFEST_V2.json`](file:///C:/CT502H/thesis-cti/docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json), 72/72 SHA-256 verified artifacts)  
**Parent Pipeline Checkpoints:** [`336d54e`](file:///C:/CT502H/thesis-cti) (LLM-1.2B) → [`dc66755`](file:///C:/CT502H/thesis-cti) (RULE-1) → [`f617725`](file:///C:/CT502H/thesis-cti) (RULE-2) → [`9d379b8`](file:///C:/CT502H/thesis-cti) (RULE-3) → [`713cae2`](file:///C:/CT502H/thesis-cti) (RULE-4) → RULE-5 / APP-4.4D  
**Current Frontend Test Suite:** **44 test files passed, 863 tests passed, 0 failed** (100% deterministic offline pass rate)  
**Live Safety Setting:** `OPENAI_LIVE_ENABLED=false` (fail-closed offline boundary enforced)  

---

## 1. Executive Summary

The `thesis-cti` research project (SigmaGen) investigates automated Cyber Threat Intelligence (CTI) observable extraction, canonical entity resolution, hybrid knowledge-graph-guided evidence retrieval, security ticket grounding, and verifiable large language model (LLM) detection specification synthesis.

The system enforces a strict two-stage pipeline architecture: an LLM is never permitted to directly author unconstrained raw Sigma YAML rules. Instead, the LLM produces a strongly typed detection specification evaluated by a fail-closed deterministic validator, which is subsequently compiled by a deterministic compiler, validated by external pySigma AST parsers, translated into target SIEM queries, and evaluated against controlled replay fixtures.

As of Phase APP-4.4E (including Batches E3-B2.3.4 and E3-B2.3.5):
1. End-to-end grounded generation from threat report to validated SIEM queries.
2. Formal pySigma AST conformance and multi-backend query transpilation (Splunk SPL, Elastic DSL).
3. Controlled benchmark replay evaluation across independently labeled procedure-derived fixtures.
4. Cryptographically frozen experimental evidence (72/72 artifacts in APP-4.4D).
5. Frontend story-first workspace with strict three-level verification gating (Specification Verification, pySigma Conformance, and conservative Deployment Readiness).
6. Documented research limitations (L1–L5), explicit macro/micro metric derivations, and manifest structure verification (E3-B2.3.4 & E3-B2.3.5: implemented and verified by automated regression tests).

---

## 2. Completed Major Stages

| Stage | Version / Identifier | Authoritative Checkpoint | Verification Status | Key Capability & Output |
|---|---|---|---|---|
| **Data Ingestion & Normalization** | v1.0 | Historical | Complete | Multi-source catalog ingestion across CTI-REALM, MITRE ATT&CK STIX 2.1, and DigitalSide OSINT feeds; 11,581 Unified Evidence Records. |
| **Entity Resolution & Evidence Quality** | v1.2.1 | Historical | Complete | Deterministic SHA-256 canonical hashing; 3,713 canonical entities resolved with zero unanchored references; strict quality gate. |
| **Hybrid Evidence Retrieval** | v1.1 | Historical | Complete | BM25 + dense hybrid retrieval (Hybrid RRF reference metrics: Precision@5 = 0.3600, Recall@5 = 0.7083, Recall@10 = 0.7500, MRR = 0.9333, nDCG@10 = 0.7723). |
| **Runtime Knowledge Graph & Expansion** | Method D / KG-4A / KG-4A.1 | [`26ca441`](file:///C:/CT502H/thesis-cti) | 109 passed | Complete physical isolation (`RuntimeKnowledgeGraph` with 15,418 nodes, 6,640 edges, strictly 0 evaluation edges); adaptive Tier-1 expansion + joint candidate reranking (Method D: Precision@10 = 0.2300, Recall@10 = 0.8000, MRR = 0.8533, nDCG@10 = 0.7777, Complete Bundle Rate = 0.6000, 0 degraded queries). |
| **Knowledge Graph Strong Linkage Ablation** | KG-4B / KG-4B.1 | [`aa35137`](file:///C:/CT502H/thesis-cti) | 126 passed | Evaluation of Tier-2 semantic expansion; confirmed Method D as optimal frozen runtime baseline due to candidate displacement under strong linkage. |
| **Provenance-Aware Evidence Fusion** | EF-1.1 | [`468c8b7`](file:///C:/CT502H/thesis-cti) | 162 passed | Canonical `EvidenceBundle` container; deduplication, provenance tracking, deterministic SHA-256 evidence hashing, context integrity verification. |
| **Security Ticket Ingestion** | ST-1.1 | [`695dc67`](file:///C:/CT502H/thesis-cti) | 229 passed | Structured `SecurityTicket` ingestion; observable extraction, normalization (`NormalizedObservable`), role assignment, and fail-closed quality gate (`TicketQualityGate`). |
| **Security Ticket Enrichment & Grounding** | ST-2.3.1 | [`0e4cfac`](file:///C:/CT502H/thesis-cti) | 289 passed | Runtime-safe ticket enrichment (`EnrichedSecurityTicket`); anti-leakage guarantee (`attack_ids=[]`, `canonical_ids=[]`); pre-LLM baseline freeze. |
| **Deterministic Detection Spec Contract** | LLM-1.x (1.0, 1.1, 1.1.1, 1.1.2) | [`62371b6`](file:///C:/CT502H/thesis-cti) | 355 passed | Separation of untrusted `LLMDetectionSpecificationDraft` from system-owned `DetectionSpecification`; deterministic `DetectionSpecValidator`; fail-closed `DetectionContextBudget`. |
| **Live Provider & Grounding Hardening** | LLM-1.2A / LLM-1.2B | [`336d54e`](file:///C:/CT502H/thesis-cti) | 398 passed | `OpenAIResponsesProvider` (`client.responses.parse`); `gpt-6-luna` compatibility; single bounded repair flow; ticket-bundle identity guard; `source_context` indicator check; semantic operator matrix. |
| **Deterministic Sigma Rule Generation** | Phase RULE-1 | [`dc66755`](file:///C:/CT502H/thesis-cti) | 41 passed | Deterministic compilation of verified `DetectionSpecification` into vendor-neutral Sigma YAML (supported RULE-1 subset) with zero ungrounded field injection. |
| **External Sigma Conformance Validation** | Phase RULE-2 | [`f617725`](file:///C:/CT502H/thesis-cti) | 29 passed | Independent external validation using official `pySigma` parsers and schema checkers; AST structure preservation; zero self-referential validation bias. |
| **Backend Translation & Schema Compatibility** | Phase RULE-3 | [`9d379b8`](file:///C:/CT502H/thesis-cti) | 24 passed | Deterministic pySigma conversion to Splunk SPL and Elasticsearch DSL; field compatibility checks against Sysmon EventID 1 schema. |
| **Telemetry Replay & Offline Execution** | Phase RULE-4 | [`713cae2`](file:///C:/CT502H/thesis-cti) | 32 passed | Offline deterministic replay engine; field normalization; MDE 5,000-event telemetry feasibility audit (17 raw matches captured on Case 02). |
| **Experimental Detection Rule Evaluation** | Phase RULE-5 | Authoritative | Complete | Controlled ground-truth benchmarking (15 fixtures); macro and micro performance metrics; comparative baselines (A, B, C); structured component ablation audit. |
| **Scoped Research Freeze** | APP-4.4D | [`APP44D_FREEZE_MANIFEST_V2.json`](file:///C:/CT502H/thesis-cti/docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json) | 72/72 verified | Cryptographically frozen research manifest; Splunk execution parity audit (29/30 comparable, 96.67% observed parity); baseline DB hash locked. |
| **UI/UX Consistency & Verification Gating** | APP-4.4E (E3-B0–B2.3.5) | Current | 863 passed | Story-first workspace; strict 3-level verification gating; Stage 9 authoritative precedence; documentation consistency and research limitation disclosures (E3-B2.3.4); artifact manifest structure validation (E3-B2.3.5) — implemented and verified by tests. |

---

## 3. Current Live Pilot Findings (LLM-1.2B)

In controlled live smoke evaluation using `gpt-6-luna` (`OPENAI_MODEL=gpt-6-luna`):
- **Attempt #1**: HTTP 400 parameter incompatibility (unconditional `temperature` parameter rejected by `gpt-6-luna`; resolved by omitting temperature).
- **Attempt #2**: Generation succeeded; validator correctly intercepted a grounding contract inconsistency (`ev_ip_002` cited in top-level evidence IDs but not in any component; assigned `NEEDS_REVISION`, confidence 0.40).
- **Attempt #3**: After prompt contract hardening, `gpt-6-luna` generated a clean draft adhering to the evidence union invariant; assigned **`VERIFIED`** with confidence **0.95**, 0 validation messages, and 0 repair iterations needed.

*Scientific Note:* Attempt #3 represents a controlled single-case smoke observation demonstrating contract adherence. It is not an empirical claim of general model generalization.

---

## 4. Research Limitations & Scientific Interpretation

### 4.1 Evaluation Scope

The empirical evaluation of SigmaGen rules was conducted across two distinct environments:
1. **Controlled Procedure-Derived Labeled Benchmark (`outputs/rule_evaluation/benchmark/`)**:
   - Total evaluated events: 15 (7 positive attack procedure controls, 8 negative benign background controls).
   - Total event-rule pairs evaluated: 15 ($6 + 5 + 4 = 15$).
   - `case_01_powershell_encoded`: 3 ATTACK, 3 BENIGN (Atomic Red Team T1059.001 procedures vs. administrative SCCM/deployment scripts).
   - `case_02_scheduled_task`: 2 ATTACK, 3 BENIGN (MITRE ATT&CK T1053.005 persistence vs. legitimate Office ClickToRun, Edge update, defrag maintenance).
   - `case_03_c2_network_connection`: 2 ATTACK, 2 BENIGN (DigitalSide C2 IOC egress simulations vs. enterprise HTTPS traffic).
2. **Empirical Unlabeled Host Telemetry Replay (`deviceprocessevents.jsonl`)**:
   - 5,000 inspected raw process creation events across 73 columns.
   - Replay status is strictly `DIAGNOSTIC_ONLY`.

### 4.2 Benchmark Metrics & Provenance (Macro vs. Micro Reconciliation)

All empirical classification metrics derive strictly from the 15-event controlled benchmark contingency table, persisted in `outputs/rule_evaluation/summary.json` and `docs/research/app44d/D3_CONTROLLED_REPLAY_RESULTS.md`:

$$\text{Pooled Contingency Matrix: } TP = 7, \quad FP = 1, \quad TN = 7, \quad FN = 0 \quad (\text{Total } = 15)$$

- **Case 01 (PowerShell)**: $TP=3, FP=0, TN=3, FN=0$ $\implies P=1.0000, R=1.0000, F1=1.0000, FPR=0.0000$.
- **Case 02 (Scheduled Task)**: $TP=2, FP=1, TN=2, FN=0$ $\implies P=0.6667, R=1.0000, F1=0.8000, FPR=0.3333$.
- **Case 03 (C2 Network)**: $TP=2, FP=0, TN=2, FN=0$ $\implies P=1.0000, R=1.0000, F1=1.0000, FPR=0.0000$.

#### Numerical Consistency Audit (Macro vs. Micro Aggregation):

| Metric | Macro Average (Per-Rule Unweighted Mean) | Micro Pooled (All 15 Evaluated Events) | Mathematical Derivation |
| :--- | :---: | :---: | :--- |
| **Precision** | **0.8889** | **0.8750** | Macro: $(1.0 + 0.6667 + 1.0)/3$; Micro: $7 / (7 + 1) = 7/8$ |
| **Recall (TPR)** | **1.0000** | **1.0000** | Macro: $(1.0 + 1.0 + 1.0)/3$; Micro: $7 / (7 + 0) = 7/7$ |
| **F1-Score** | **0.9333** | **0.9333** | Macro: $(1.0 + 0.8 + 1.0)/3$; Micro: $2 \cdot 0.875 \cdot 1.0 / (0.875 + 1.0)$ |
| **False Positive Rate** | **0.1111** | **0.1250** | Macro: $(0.0 + 0.3333 + 0.0)/3$; Micro: $1 / (1 + 7) = 1/8$ |
| **Specificity** | **0.8889** | **0.8750** | Macro: $(1.0 + 0.6667 + 1.0)/3$; Micro: $7 / (7 + 1) = 7/8$ |
| **Accuracy** | **0.9333** | **0.9333** | Macro: $(1.0 + 0.8 + 1.0)/3$; Micro: $(7 + 7) / 15 = 14/15$ |

**Resolution of Apparent Numerical Discrepancy:**  
The reported figures of `Precision = 0.8889` vs. `0.8750` and `FPR = 0.1111` vs. `0.1250` do not represent an empirical contradiction or error. They are the exact mathematical consequences of **Macro-Averaging** (treating each of the three targeted rule cases with equal weight) versus **Micro-Pooling** (aggregating all 15 events into a single global 2x2 contingency table). Both values are persisted verbatim in `outputs/rule_evaluation/summary.json` under `"macro_metrics"` and `"micro_metrics"`.

### 4.3 Known Research Limitations

In accordance with strict scientific integrity, the following five limitations are explicitly disclosed:

1. **L1 — Small Labeled Benchmark:**  
   The quantitative evaluation rests upon 15 independently labeled procedure-derived events (7 ATTACK, 8 BENIGN). While mathematically valid for proof-of-concept verification, **this sample size is too small to establish generalizable detection effectiveness or statistical power**. It cannot establish statistical robustness, confidence intervals, or enterprise-scale false positive rates.
2. **L2 — Narrow Case Coverage:**  
   The benchmark covers exactly three targeted threat scenarios: PowerShell encoded execution (`case_01`), Windows scheduled task creation (`case_02`), and outbound C2 IP connection (`case_03`). **These three cases cannot represent the full diversity of cybersecurity incidents, multi-platform environments (e.g. Linux audit logs, cloud infrastructure), heterogeneous log sources, or evasive adversary variations**. For example, PowerShell variants using alternative encoding switches (`-e`, `-EncodedCommand`) or piped expressions were not evaluated and represent documented detection blind spots.
3. **L3 — Unresolved Leakage Audit:**  
   The independent partition audit (`LeakageAuditor`) recorded `leakage_status: UNRESOLVED` across all three cases (`all_cases_clean: false`, `any_unresolved_leakage: true`, `any_confirmed_leakage: false`). Although direct benchmark identifier contamination was **NOT DETECTED**, semantic historical exposure remains **UNRESOLVED** because early retrieval queries and full LLM prompt transcripts were not completely preserved on disk during initial generation. **Leakage is not definitively absent, and completed replay or evaluation does not imply a CLEAN leakage status.**
4. **L4 — Incomplete Ablation Artifacts:**  
   Component ablation configurations A1 (No KG), A2 (No Fusion), A3 (Single-Source CTI), and A4 (No Multi-Source Enrichment) lack executable ablated rule artifacts on disk (`status: "ABLATION_ARTIFACT_UNAVAILABLE"`). In accordance with the thesis zero-fabrication policy, reporting invented metric deltas is strictly prohibited; deltas are recorded as `null`. **This limits empirical reproducibility and prevents formal quantitative verification of causal attribution for individual upstream components.**
5. **L5 — MDE Telemetry Lacks Ground Truth:**  
   The empirical MDE host telemetry dataset (`deviceprocessevents.jsonl`) contains 5,000 inspected records across 73 columns, where zero ground-truth label columns exist (`explicit_ground_truth_labels_found = 0`). Every record is objectively `UNKNOWN`. The 17 empirical matches observed in Case 02 represent legitimate administrative Office ClickToRun maintenance tasks (`OfficeClickToRun.exe /create ...`). In the raw empirical telemetry stream, **these alerts were never converted into False Positives or True Positives; they remain formally UNKNOWN**. Unlabeled empirical match counts support diagnostic execution observations but **cannot support ground-truth classification metrics** ($TP, FP, TN, FN$, Precision, Recall, F1, FPR).

### 4.4 Unsupported Generalization Claims (Explicit Prohibitions)

All validated Precision, Recall, F1, and FPR metrics apply **exclusively to the specific controlled labeled benchmark on which they were evaluated**. They do **NOT** demonstrate or justify claims of:
- General detection effectiveness across broader adversary techniques.
- Real-world SOC operational deployment readiness.
- Enterprise-wide false positive elimination.
- Cross-environment SIEM performance or execution equivalence.
- Statistical generalization to unseen adversary attacks.
- Robustness across unverified or non-Sysmon enterprise log sources.
- Universal semantic equivalence between Sigma YAML ASTs and backend SIEM engines.

Furthermore:
- A successful pySigma AST parse establishes syntactic validity only; it does not measure empirical detection effectiveness.
- A completed controlled replay establishes predicate executability only; it does not establish production deployment readiness.
- A rule lifecycle state such as `RULE_READY` reflects pipeline completion only; it must not be presented as proof of operational readiness.

### 4.5 Frozen Artifact Integrity (APP-4.4D)

All experimental data, controlled replay traces, baseline comparisons, and thesis evaluation records are cryptographically pinned under `docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json`. Integrity verification confirms that **72 of 72 frozen files remain identical** to their authoritative SHA-256 hashes, with zero missing or modified files.

### 4.6 Remaining Validation Work

Future research beyond the scope of this demonstration prototype requires:
1. Expansion of labeled benchmark corpora to cover broader ATT&CK tactics, techniques, and procedures (TTPs).
2. Prospective evaluation against independently curated, ground-truth-labeled enterprise endpoint telemetry.
3. Full transcript capture of all LLM prompts and retrieval steps to achieve a resolved `CLEAN` leakage audit.
4. Systematic compilation and persistence of executable ablated rule artifacts for empirical causal attribution.

---

## 5. Current Planned Next Phase & Future Work

Phase APP-4.4E focuses on frontend scientific copy hardening, story-first case navigation, and strict verification gating. The following downstream components are demonstrator-level or planned future research and are **NOT operational in production SOC environments**:
1. Automated real-time SIEM rule push or live sensor deployment.
2. Production SOC ticket lifecycle automation (e.g. automated alert triage, ticket resolution).
3. Universal cross-backend query transpilation for non-tested SIEM engines (e.g. QRadar, Sentinel KQL, Chronicle).
4. Autonomous rule tuning and heuristic FP-suppression learning on live enterprise telemetry.

---

## 6. Navigation & References

- Research Freeze Manifest: [APP44D_FREEZE_MANIFEST_V2.json](file:///C:/CT502H/thesis-cti/docs/research/app44d/APP44D_FREEZE_MANIFEST_V2.json)
- Freeze Acceptance Dossier: [APP44D_FREEZE_ACCEPTANCE.md](file:///C:/CT502H/thesis-cti/docs/research/app44d/APP44D_FREEZE_ACCEPTANCE.md)
- Controlled Replay Results: [D3_CONTROLLED_REPLAY_RESULTS.md](file:///C:/CT502H/thesis-cti/docs/research/app44d/D3_CONTROLLED_REPLAY_RESULTS.md)
- Experimental Rule Evaluation: [RULE5_EXPERIMENTAL_RULE_EVALUATION.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/RULE5_EXPERIMENTAL_RULE_EVALUATION.md)
- Telemetry Replay Protocol: [RULE4_TELEMETRY_REPLAY.md](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE4_TELEMETRY_REPLAY.md)
- Backend Compatibility: [RULE3_BACKEND_SCHEMA_COMPATIBILITY.md](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE3_BACKEND_SCHEMA_COMPATIBILITY.md)
- External Conformance: [RULE2_SIGMA_CONFORMANCE.md](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE2_SIGMA_CONFORMANCE.md)
- Deterministic Compiler: [RULE1_SIGMA_GENERATION.md](file:///C:/CT502H/thesis-cti/docs/07_rule_generation/RULE1_SIGMA_GENERATION.md)
- Data Split Policy: [DATA_SPLIT_POLICY.md](file:///C:/CT502H/thesis-cti/docs/08_evaluation/DATA_SPLIT_POLICY.md)
- E2 Architecture & Workspace: [E2_INFORMATION_ARCHITECTURE.md](file:///C:/CT502H/thesis-cti/docs/frontend/app44e/E2_INFORMATION_ARCHITECTURE.md)
