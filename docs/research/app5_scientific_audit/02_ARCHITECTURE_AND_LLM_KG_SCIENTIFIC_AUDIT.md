# SIGMAGEN SCIENTIFIC AUDIT — DOCUMENT 02
# ARCHITECTURE, LLM & KNOWLEDGE GRAPH SCIENTIFIC AUDIT

**Official Thesis Title:** *Phân tích sự cố an ninh mạng dựa trên mô hình ngôn ngữ lớn và đồ thị tri thức hỗ trợ sinh luật phát hiện*  
**System:** SigmaGen — Grounded CTI Detection Engineering Demonstrator  
**Audit Milestone:** APP-5 Batch 1 — Read-Only Scientific & Thesis Readiness Audit  
**Status:** **AUTHORITATIVE SCIENTIFIC AUDIT (READ-ONLY)**

---

## 1. Real Source-Code Execution Architecture

### 1.1 End-to-End Execution Trace
In SigmaGen, the transformation of an unstructured or semi-structured incident description into an authorized Sigma detection rule proceeds through a strictly linear, fail-closed pipeline. The operational flow connects twelve discrete modules:

```mermaid
flowchart TD
    Raw["Security Ticket Ingestion\n(Raw JSON / Text / Markdown)"] --> ST1["ST-1: Ingestion & Quality Gate\n(Observable Extraction & Normalization)"]
    ST1 --> ST2["ST-2: Grounding & Enrichment\n(Safe Observable Enrichment; Anti-Leakage)"]
    ST2 --> RET["Workflow Stage 4: Hybrid CTI Retrieval\n(BM25 Lexical + Dense Vector + Exact RRF)"]
    RET --> KG["Workflow Stage 5: Runtime KG Traversal\n(Adaptive 2-Hop BFS & Candidate Scoring)"]
    KG --> EF["Workflow Stage 6: Multi-Source Evidence Fusion\n(EvidenceBundle Aggregation & Scoring)"]
    EF --> CTX["Workflow Stage 7: Detection Context Assembly\n(Context Budget Hardening: max 12k chars)"]
    CTX --> LLM["Workflow Stage 8: LLM Draft Synthesis\n(Structured Draft: LLMDetectionSpecificationDraft)"]
    LLM --> VAL["Workflow Stage 9: Deterministic Validation Gate\n(DetectionSpecValidator: 8-Dimension Check)"]
    VAL -->|VERIFIED| COMP["Workflow Stage 10: Deterministic Sigma Compiler\n(Deterministic AST Generation & YAML)"]
    COMP --> PYS["Workflow Stage 11: Multi-Gate pySigma Conformance\n(External pySigma AST & Schema Verification)"]
    PYS --> REG["Workflow Stage 12: Production Catalog Registration\n(Database Persistence & Status Binding)"]

    VAL -->|NEEDS_REVISION| REP["Single-Repair Fallback\n(max_repair_attempts = 1)"]
    REP --> LLM
    VAL -->|REJECTED / Final Failure| GATED["Generation Gated / FAILED\n(Zero Unverified Rules Compiled)"]

    classDef stage fill:#e2e8f0,stroke:#334155,stroke-width:1.5px;
    classDef gate fill:#fef3c7,stroke:#d97706,stroke-width:2px;
    classDef fail fill:#fee2e2,stroke:#ef4444,stroke-width:1.5px;
    class Raw,ST1,ST2,RET,KG,EF,CTX,LLM,COMP,PYS,REG stage;
    class VAL gate;
    class GATED fail;
```

---

### 1.2 The Canonical 12 Persisted Stages vs. Internal Operations

In the database, the execution lifecycle is persisted as a `GenerationRunRecord` with 12 distinct `GenerationStepRecord` entries, defined in [`backend/application/services/generation_workflow_service.py`](file:///c:/CT502H/thesis-cti/backend/application/services/generation_workflow_service.py):

| Canonical Stage Index & Enum | Workflow Stage Name in UI | Internal Technical Operation | Concrete Input & Output | Persisted Metadata & Evidence |
| :---: | :--- | :--- | :--- | :--- |
| **Stage 1**<br>`CREATED` | Run Initialization | Instantiates run record, sets mode (`FROZEN_DEMO` or `LIVE_GENERATION`), validates ticket presence. | Input: `ticket_id`<br>Output: `run_id` | Initial timestamps, run configuration, operating mode. |
| **Stage 2**<br>`TICKET_INGESTED` | ST-1 Ingestion & Quality Gate | Parses ticket, extracts observables (10 types), executes `TicketQualityGate`. | Input: Raw ticket payload<br>Output: `NormalizedSecurityTicket` | Observable counts by type, quality score, validation status. |
| **Stage 3**<br>`ENRICHMENT_COMPLETED` | ST-2 Normalization & Entities | Resolves canonical threat entities; applies anti-leakage invariants (`attack_ids=[]`, `canonical_ids=[]`). | Input: `NormalizedSecurityTicket`<br>Output: `EnrichedSecurityTicket` | Normalized observable values, entity resolution mappings, anti-leakage audit confirmation. |
| **Stage 4**<br>`RETRIEVAL_COMPLETED` | Hybrid CTI Retrieval | Executes parallel BM25 and dense vector search over unified evidence; merges via Reciprocal Rank Fusion ($k=60$). | Input: Extracted observables & title<br>Output: Top-$K$ candidate evidence items | Candidate count (typically 50), top evidence IDs, retrieval latencies, RRF ranks. |
| **Stage 5**<br>`KG_COMPLETED` | Runtime KG Expansion | Evaluates `AdaptiveExpansionPolicy`, executes bounded 2-hop BFS on `RuntimeKnowledgeGraph`, scores candidates via `GraphCandidateScorer`. | Input: Retrieval seeds (top-3)<br>Output: Traversed graph paths & candidate nodes | Traversed edge count, discovered node IDs, relational path tuples, hop penalties applied. |
| **Stage 6**<br>`FUSION_COMPLETED` | Multi-Source Evidence Fusion | Pools flat and graph candidates, calculates 4-factor fusion scores, resolves multi-source correlations into `EvidenceBundle`. | Input: Retrieval + Graph candidates<br>Output: `EvidenceBundle` (deterministic UUIDv5) | Selected evidence count, provenance attribution (CTI-REALM, ATT&CK, DigitalSide), bundle hash basis. |
| **Stage 7**<br>`CONTEXT_BUILT` | Detection Context Assembly | Serializes evidence bundle into formatted prompt context, enforces budget limit (`max_context_chars = 12,000`). | Input: `EnrichedSecurityTicket` + `EvidenceBundle`<br>Output: `DetectionGenerationContext` | Serialized character count, token estimate, truncation flags, prompt template hash. |
| **Stage 8**<br>`DRAFT_GENERATED` | LLM Detection Draft Synthesis | Calls LLM provider with structured JSON schema prompt, captures proposal without mutating system fields. | Input: System prompt + User context<br>Output: `LLMDetectionSpecificationDraft` | Raw draft JSON, model name, provider latency, token usage (`prompt`, `completion`, `total`). |
| **Stage 9**<br>`SPEC_VERIFIED` | Deterministic Validation Gate | Evaluates draft against `DetectionSpecValidator` across 8 structural and grounding dimensions. | Input: `LLMDetectionSpecificationDraft`<br>Output: `DetectionSpecification` (`VERIFIED` or `NEEDS_REVISION`) | Validation outcome, error violation list, validated confidence score, authorized spec UUID. |
| **Stage 10**<br>`RULE_COMPILED` | Deterministic Sigma Compilation | Compiles validated detection specification into standard Sigma YAML representation via deterministic AST generator. | Input: `DetectionSpecification`<br>Output: Sigma Rule AST & YAML text | Compiled rule UUID, rule title, YAML character count, compiler code hash (`SHA-256`). |
| **Stage 11**<br>`RULE_VALIDATED` | Multi-Gate pySigma Conformance | Invokes external `pySigma` library for AST parsing, syntax validation, and schema conformance. | Input: Compiled Sigma YAML<br>Output: pySigma validation result | `pysigma_ast_status` (`PASS`), schema validity, parser warnings count, error log. |
| **Stage 12**<br>`RULE_READY` | Rule Production Registration | Persists final `SigmaRuleRecord`, updates catalog status to `ACTIVE`, links generation run to rule ID. | Input: Validated Sigma Rule<br>Output: Registered database rule record | Rule database ID, catalog status, author attribution, target SIEM profile bindings. |

---

### 1.3 Detailed Component-by-Component Documentation

| Pipeline Component | Real File & Primary Method | Real Input & Output | Scientific Role | Underlying Algorithm / Technique | Persisted Evidence Artifact | Technical Verification | Experimental Verification | Known Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Ticket Ingestion** | [`backend/tickets/ticket_ingestion_service.py`](file:///c:/CT502H/thesis-cti/backend/tickets/ticket_ingestion_service.py): `ingest_ticket()` | Input: Raw text/JSON<br>Output: `NormalizedSecurityTicket` | Structured input parsing & observable extraction | Regex tokenizers, refanging rules, fail-closed quality gate | `SecurityTicketRecord` in `data/app.db` | Test suite: `tests/tickets/test_ticket_ingestion.py` | Evaluated on 9 CTI reports: Recall=0.86, Precision=0.72 | Does not perform high-level incident triage or campaign intent classification. |
| **Ticket Enrichment** | [`backend/tickets/enrichment/ticket_enrichment_service.py`](file:///c:/CT502H/thesis-cti/backend/tickets/enrichment/ticket_enrichment_service.py): `enrich_ticket()` | Input: `NormalizedSecurityTicket`<br>Output: `EnrichedSecurityTicket` | Observable grounding & entity linking | Canonical dictionary lookup, exact string normalization | `SecurityTicketRecord` metadata | Test suite: `tests/tickets/test_ticket_enrichment.py` | Evaluated across 50 entity merges: Precision=0.90 | Runtime inputs require `attack_ids=[]` to prevent benchmark label contamination. |
| **Hybrid Retrieval** | [`backend/services/hybrid_retrieval_service.py`](file:///c:/CT502H/thesis-cti/backend/services/hybrid_retrieval_service.py): `retrieve_evidence()` | Input: Observables & query<br>Output: List of `EvidenceItem` | Multi-channel threat intelligence retrieval | BM25 lexical search + dense vector cosine similarity merged via RRF ($k=60$) | Retrieval run records, step metadata | Test suite: `tests/retrieval/test_hybrid_retrieval.py` | 10 holdout queries: MRR=0.9333, nDCG@10=0.7723, Recall@10=0.7500 | Dense search alone performs poorly on exact IOCs (MRR=0.5754). |
| **Runtime KG Expansion** | [`backend/graph/runtime_knowledge_graph.py`](file:///c:/CT502H/thesis-cti/backend/graph/runtime_knowledge_graph.py): `expand_neighborhood()` | Input: Seed nodes (top-3)<br>Output: Graph paths & candidate nodes | Relational ontology traversal | Bounded 2-hop BFS with linear hop penalty ($0.15 \times (\text{hops}-1)$) | Traversed edge metadata in Stage 5 | Test suite: `tests/graph/test_runtime_knowledge_graph.py` | Method D eliminated candidate displacement on `HOLDOUT-Q05` (hits recovered from 2 to 4) | Graph expansion achieves $\Delta \text{Recall@10} = +0.0000$ net gain over flat RRF. |
| **Evidence Fusion** | [`backend/fusion/evidence_fusion_service.py`](file:///c:/CT502H/thesis-cti/backend/fusion/evidence_fusion_service.py): `fuse_evidence()` | Input: Flat + Graph candidates<br>Output: `EvidenceBundle` | Multi-source provenance reconciliation | 4-factor scoring model: query overlap, seed authority, relation prior, hop penalty | `EvidenceSnapshotRecord` with UUIDv5 hash | Test suite: `tests/fusion/test_evidence_fusion.py` | Deterministic bundle hashing verified across all 19 regression tickets | Scoring weight formula ($0.40, 0.35, 0.25$) was not isolated via end-to-end detection ablation. |
| **Context Assembly** | [`backend/detection_spec/context_assembler.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/context_assembler.py): `assemble_context()` | Input: Ticket + EvidenceBundle<br>Output: `DetectionGenerationContext` | Prompt context construction & budget capping | Structured formatting with untrusted delimiters and fail-closed character limit (12,000) | `GenerationStepRecord` metadata in Stage 7 | Test suite: `tests/detection_spec/test_context_assembler.py` | Context budget invariant verified on 28 controlled drafts and 15 live runs | Truncates low-priority evidence items when token budget is exceeded. |
| **Detection Spec Drafting** | [`backend/detection_spec/gemini_provider.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/gemini_provider.py): `generate_draft()` | Input: System prompt + context<br>Output: `LLMDetectionSpecificationDraft` | Threat hypothesis synthesis | LLM structured output parsing conforming to Pydantic schema | Raw draft stored in step metadata in Stage 8 | Test suite: `tests/detection_spec/test_gemini_provider.py` | Live Gemini pilot ($N=15$): 100% schema validity (9/9), but 88.9% grounding errors | Subject to external provider quota exhaustion (HTTP 429) and network timeouts. |
| **Deterministic Validator** | [`backend/detection_spec/detection_spec_validator.py`](file:///c:/CT502H/thesis-cti/backend/detection_spec/detection_spec_validator.py): `validate()` | Input: `LLMDetectionSpecificationDraft`<br>Output: `DetectionSpecification` | Post-generation quality gating | Deterministic rule checking: ATT&CK taxonomy, evidence set-union, operator semantics | `ValidationRunRecord` in `data/app.db` | Test suite: `tests/detection_spec/test_validator.py` | Intercepted 8 ungrounded log source services and 1 operator error in live pilot | Does not evaluate open-world semantic validity outside defined taxonomies. |
| **Sigma Compiler** | [`backend/rule_generation/deterministic_sigma_compiler.py`](file:///c:/CT502H/thesis-cti/backend/rule_generation/deterministic_sigma_compiler.py): `compile()` | Input: `DetectionSpecification`<br>Output: Sigma YAML text | Deterministic detection syntax synthesis | Intermediate AST representation, canonical key ordering, indent serialization | `compilation_manifest.json`, Sigma YAML | Test suite: `tests/rule_generation/test_compiler.py` | 100% compilation success across Cases 01–03 and live runs | Compiles only the supported operator subset; does not support complex temporal correlations. |
| **pySigma Validator** | [`backend/rule_validation/external_sigma_validator.py`](file:///c:/CT502H/thesis-cti/backend/rule_validation/external_sigma_validator.py): `validate_rule()` | Input: Sigma YAML text<br>Output: Conformance result | External syntactic & AST verification | Official `pySigma` library AST parsing & schema validation | `ValidationRunRecord` with parser status | Test suite: `tests/rule_validation/test_external_validator.py` | 100% pySigma AST validity confirmed across all generated rules | pySigma validity confirms syntax compliance, not real-world telemetry detection efficacy. |
| **Rule Registration** | [`backend/persistence/repositories/sigma_rule_repo.py`](file:///c:/CT502H/thesis-cti/backend/persistence/repositories/sigma_rule_repo.py): `create()` | Input: Validated Sigma Rule<br>Output: `SigmaRuleRecord` | Rule lifecycle management & storage | Relational SQLite persistence with foreign-key generation run linkage | `SigmaRuleRecord` in `data/app.db` | Test suite: `tests/persistence/test_repositories.py` | Rehearsal demo verified 100% database persistence integrity | Relies on local SQLite; lacks multi-user RBAC or distributed SIEM synchronization. |

---

### 1.4 Downstream Execution Workflows

In addition to the 12-stage generation pipeline, four downstream execution workflows are implemented:

```mermaid
flowchart LR
    Rule["Compiled Sigma Rule"] --> SPL["1. Splunk SPL Translation\n(SplunkBackendAdapter)"]
    Rule --> REP["2. Telemetry Replay\n(TelemetryReplayService)"]
    REP --> EVAL["3. Ground-Truth Evaluation\n(RuleEvaluationService)"]
    Rule --> ABL["4. No-KG Ablation Harness\n(ControlledAblationService)"]
```

1. **Splunk SPL Translation ([`backend/rule_backend/splunk_backend_adapter.py`](file:///c:/CT502H/thesis-cti/backend/rule_backend/splunk_backend_adapter.py)):**
   - Transpiles compiled Sigma YAML into executable Splunk search queries using `pySigma-backend-splunk`.
   - Maps generic Sigma field names (e.g. `CommandLine`, `Image`) to target SIEM schemas (e.g. Windows Sysmon vs. Microsoft Defender for Endpoint).
   - Technical Status: **Operational** (1 translation record per compiled rule verified in rehearsal).
2. **Telemetry Replay Execution ([`backend/rule_execution/telemetry_replay_service.py`](file:///c:/CT502H/thesis-cti/backend/rule_execution/telemetry_replay_service.py)):**
   - Replays compiled detection rules against local event streams without external SIEM clusters.
   - Evaluates boolean predicate matches over normalized telemetry records.
   - Technical Status: **Operational** (Executed against 5,000 raw MDE telemetry records and benchmark event fixtures).
3. **Controlled Ground-Truth Evaluation ([`backend/rule_evaluation/evaluation_runner.py`](file:///c:/CT502H/thesis-cti/backend/rule_evaluation/evaluation_runner.py)):**
   - Evaluates rule execution matches against independently labeled attack and benign events.
   - Computes formal confusion matrices ($TP, FP, TN, FN$), Precision, Recall, F1, and False Positive Rate.
   - Technical Status: **Operational on controlled procedure fixtures (Cases 01–03, $N=15$ events)**; declared `GROUND_TRUTH_UNAVAILABLE` on raw uncurated enterprise telemetry.
4. **Controlled No-KG Ablation Harness ([`backend/analysis/no_kg_ablation_evaluator.py`](file:///c:/CT502H/thesis-cti/backend/analysis/no_kg_ablation_evaluator.py)):**
   - Evaluates parallel generation arms: Arm A0 (`KG_ASSISTED`) vs. Arm A1 (`NO_KG`).
   - Technical Status: **Verified in offline hardened smoke test** (`outputs/experiments/no_kg_ablation/`); verified ranking invariance and timeout controls.

---

## 2. LLM Scientific Contribution Audit

### 2.1 Supported Generation Modes
SigmaGen implements three distinct generation provider modes:

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 3 GENERATION MODES IN SIGMAGEN                                                                  │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Mode 1: FROZEN_DEMO                                                                             │
│   Re-uses authoritative, bit-for-bit frozen research artifacts (Cases 01–03) without network   │
│   or model inference. Guarantees 100% deterministic rehearsal and offline verification.         │
│                                                                                                 │
│ Mode 2: CONTROLLED_TEST_PROVIDER (controlled-deterministic-v1)                                  │
│   Offline, seeded mock provider implementing the full generation contract. Used for regression  │
│   testing, fault injection, and deterministic grounding quality evaluation (N=28).             │
│                                                                                                 │
│ Mode 3: EXTERNAL_LIVE_PROVIDER (gemini-3.6-flash / gpt-6-luna)                                  │
│   Live remote network API calls using greedy decoding (temperature=0.0) with local Pydantic     │
│   schema enforcement and prompt hardening.                                                      │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 2.2 Conceptual & Methodological Distinctions
To evaluate the LLM's scientific contribution rigorously, four concepts must be clearly distinguished:

- **A. Deterministic Demonstration of the Pipeline:**  
  The software engineering infrastructure (FastAPI, SQLite, Vue 3, Vite, and offline mock providers) reliably executes the 12-stage workflow from ticket to registered Sigma rule. This proves system *plumbing and integration feasibility*, not model intelligence.
- **B. Schema-Constrained Generation Architecture:**  
  The system forces model output into an intermediate data transfer object (`LLMDetectionSpecificationDraft`) before rule compilation. This decouples threat logic reasoning from SIEM query syntax, preventing syntax errors from reaching the compiler.
- **C. Generative LLM Performance Measured Experimentally:**  
  In the live pilot on `gemini-3.6-flash` ($N=15$ attempts, 9 successful responses), the model demonstrated high structural stability (Fields Jaccard = 1.000, ATT&CK Jaccard = 1.000) under `temperature=0.0`. However, discrete values varied (Selection Values Jaccard = 0.533, Log Source Agreement = 45.0%), proving that setting temperature to 0.0 does not ensure identical generation across independent calls.
- **D. LLM Hallucination & Grounding Errors Measured Against Independent References:**  
  In the live Gemini stability experiment, **100.0% (9/9) of successful model outputs were schema-valid JSON, yet only 11.1% (1/9) passed deterministic grounding verification**. 88.9% (8/9) were assigned `NEEDS_REVISION` because the model invented ungrounded log source services (e.g. `powershell`, `sysmon` when the ticket only authorized `process_creation`) or used invalid list operators.

---

### 2.3 Authoritative Evaluation Answer

> **Evaluation Question:**  
> *"Does the existing experimental evidence establish that using an LLM improves Sigma rule generation quality?"*

$$\mathbf{VERDICT:\ PARTIALLY\ SUPPORTED}$$

#### Scientific Justification:
1. **What Is Empirically Supported:**  
   The experimental evidence proves that **incorporating an LLM within a two-stage decoupled architecture allows automated synthesis of complex, multi-predicate detection logic** (e.g. pairing process executable paths with specific behavioral CLI flags) that outperforms naive keyword matching (Baseline A) and raw string copying (Baseline B).
2. **What Is NOT Supported (Crucial Scientific Boundaries):**  
   - The evidence does **NOT** establish that the LLM autonomously writes correct detection rules without human or system guidance. On the contrary, the empirical data shows an **88.9% grounding failure rate** under live LLM generation when unconstrained by post-generation validation.
   - The high pass rate (92.9%) observed in Grounding Quality ($N=28$) was measured on `CONTROLLED_TEST_PROVIDER`, not live LLMs. Controlled test provider success must never be equated with live LLM accuracy.
   - The existence of validation gates does **not** eliminate LLM hallucination; rather, it **intercepts** hallucinations before rule compilation. The LLM still hallucinates; the system simply refuses to compile the hallucinated drafts.

---

## 3. Knowledge Graph Scientific Contribution Audit

### 3.1 Graph Construction & Topology Baseline
The SigmaGen Knowledge Graph is constructed from authoritative threat intelligence sources:
- **MITRE ATT&CK STIX 2.1:** Tactics, techniques, sub-techniques, malware, tools, intrusion sets, and relationship edges.
- **CTI-REALM:** Benchmark scenarios, analytics, detection strategies, and telemetry source schemas.
- **DigitalSide Threat Feeds:** Threat indicators, hashes, network domains, and malware family correlations.

#### Audited Graph Manifest (`outputs/kg_v1/kg_v1_manifest.json`):
- **Total Nodes:** 15,468 (11,539 evidence items, 1,758 analytics, 1,412 canonical entities, 699 detection strategies, 50 benchmark scenarios, 10 telemetry sources).
- **Total Edges:** 7,318.
- **Evaluation-Only Edges:** 678 (Physically isolated in `EvaluationLabelStore` to prevent data leakage).
- **Operational & Reference Edges (Runtime Graph):** 6,640 edges.
- **Runtime Node Population:** 15,418 nodes (15,468 total minus 50 quarantined benchmark scenario nodes).

---

### 3.2 Six Degrees of Knowledge Graph Attribution

To avoid misleading claims, the scientific audit separates graph functionality into six distinct levels of attribution:

```
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 6 LEVELS OF KNOWLEDGE GRAPH ATTRIBUTION                                                         │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Level 1: Graph Functionality (Verified)                                                         │
│   RuntimeKnowledgeGraph loads 15,418 nodes and executes 2-hop BFS traversals without exceptions.│
│                                                                                                 │
│ Level 2: Graph Evidence Discovery (Verified)                                                    │
│   Traversals discover related entity nodes and relational path triples from retrieval seeds.    │
│                                                                                                 │
│ Level 3: Graph Evidence Selected by Fusion (Verified Bounded)                                   │
│   JointCandidateReranker pools graph candidates with flat candidates under Method D scoring.    │
│                                                                                                 │
│ Level 4: Graph Facts Included in Generation Context (Empirically Limited)                       │
│   In the hardened offline smoke test, 40 edges were traversed, but 0 prompt triples entered     │
│   the LLM context due to token budget filtering.                                                │
│                                                                                                 │
│ Level 5: Rule Quality Changes Attributable to KG (Partially Evaluated in Retrieval)             │
│   Eliminated candidate displacement on HOLDOUT-Q05, but net Delta Recall@10 = +0.0000.          │
│                                                                                                 │
│ Level 6: Empirical Detection Performance Changes Attributable to KG (Unevaluated)               │
│   Condition A1 ("No KG") detection evaluation is ABLATION_ARTIFACT_UNAVAILABLE in RULE-5.       │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 3.3 Deep Analysis of the A0 vs. A1 Hardened Offline Smoke Test

The offline A0/A1 experiment ([`outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/`](file:///c:/CT502H/thesis-cti/outputs/experiments/no_kg_ablation/hardened_smoke_test_run_01/)) provides deep empirical insights into how the Knowledge Graph interacts with the rest of the pipeline:

1. **Parity of Upstream Retrieval:**  
   Both Arm A0 (`KG_ASSISTED`) and Arm A1 (`NO_KG`) operated on identical input tickets (`TICKET-SMOKE-PS-001`) and received identical flat hybrid retrieval candidate lists (50 candidates).
2. **Graph Traversal vs. Prompt Context Disconnect (Check 4):**  
   - In Arm A0, the Knowledge Graph expanded 14 candidate nodes and traversed **40 relational edges**.
   - However, the serialized prompt context contained **0 graph triples** (`prompt_serialized_graph_triples_count = 0`).
   - *Reason:* The context assembler prioritized high-relevance flat evidence chunks under the strict character budget, discarding relational triples that did not exceed the relevance threshold.
3. **Fusion Ranking Invariance Proof (Check 5):**  
   - In Arm A1 (No-KG), graph expansion was disabled ($S_{\text{graph}} = 0$).
   - Because the 4-factor fusion formula scales remaining scores linearly by $4/3$, the relative score ordering among flat candidates remained 100% identical.
   - The top-10 evidence items selected for context assembly were **completely identical between Arm A0 and Arm A1**.
4. **Downstream Rule Compilation Parity:**  
   Because both arms received identical top-10 evidence bundles, both arms produced identical detection specifications, identical validator pass outcomes (`VERIFIED`), and identical compiled Sigma rules (`COMPILED`, pySigma `PASS`).

---

### 3.4 Authoritative Evaluation Answer

> **Evaluation Question:**  
> *"Does the existing evidence establish a causal improvement from Knowledge Graph expansion?"*

$$\mathbf{VERDICT:\ NOT\ SUPPORTED\ (WITH\ RESPECT\ TO\ NET\ DETECTION\ ACCURACY)}$$
$$\mathbf{VERIFIED\ (WITH\ RESPECT\ TO\ CANDIDATE\ DISPLACEMENT\ ELIMINATION)}$$

#### Scientific Justification:
1. **What Is Empirically Proven:**  
   The Knowledge Graph research in Phase KG-4A successfully solved a severe algorithmic defect: **candidate displacement**. In naive fixed expansion (Method B), unranked 2-hop BFS displaced relevant flat candidates, degrading Recall@10 on `HOLDOUT-Q05` from 0.3333 to 0.1667. Method D (joint reranking with linear hop penalties) completely eliminated this degradation, restoring Recall@10 to 0.3333.
2. **What Is NOT Proven (Zero Net Gain & Unevaluated Detection Efficacy):**  
   - Across the 10-query reference evaluation set, Method D achieved **$\Delta \text{Recall@10} = +0.0000$** net gain over Flat-RRF (both scored Recall@10 = 0.8000). The graph did not discover any net-new relevant evidence items that flat search missed.
   - In Phase RULE-5, ablation condition A1 ("No KG") was not evaluated on rule execution (`status = "ABLATION_ARTIFACT_UNAVAILABLE"`).
   - In the A0/A1 smoke test, identical candidate ordering and zero prompt triples proved that under the evaluated configuration, the Knowledge Graph exerted zero causal impact on the compiled Sigma rule.
3. **Recommended Thesis Positioning:**  
   The thesis must present the Knowledge Graph as an **architectural foundation for structural provenance tracking, ontology grounding, and candidate displacement elimination**, rather than claiming it provides an empirical boost to detection rule accuracy.
